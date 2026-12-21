//! Hybrid logical clock for `updated_at`. Values are unix milliseconds, so
//! they stay comparable with timestamps written before sync existed: a local
//! event gets `max(wall, last + 1)`, and observing remote changes moves `last`
//! forward so later local edits sort after everything this device has seen.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;


static LAST: AtomicI64 = AtomicI64::new(0);

/// Wall-clock unix milliseconds.
pub fn wall_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// A new, strictly increasing timestamp for a local change.
pub fn now() -> i64 {
    let wall = wall_ms();
    let prev = LAST.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |p| Some(wall.max(p + 1))).unwrap();
    wall.max(prev + 1)
}

/// Records a timestamp seen elsewhere (a remote change, or data already on disk).
pub fn observe(ts: i64) {
    LAST.fetch_max(ts, Ordering::Relaxed);
}

/// How far `ts` is ahead of this device's wall clock, in ms (0 if not ahead).
pub fn ahead_of_wall(ts: i64) -> i64 {
    (ts - wall_ms()).max(0)
}

/// Observes the newest `updated_at` in `tables`, so the clock never runs
/// behind stored data, even if the wall clock was moved back since.
pub fn seed(conn: &Connection, tables: &[&str]) -> rusqlite::Result<()> {
    let sql = tables
        .iter()
        .map(|t| format!("SELECT max(updated_at) AS m FROM {t}"))
        .collect::<Vec<_>>()
        .join(" UNION ALL ");
    let max: Option<i64> = conn.query_row(&format!("SELECT max(m) FROM ({sql})"), [], |r| r.get(0))?;
    observe(max.unwrap_or(0));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strictly_increasing() {
        let mut prev = now();
        for _ in 0..10_000 {
            let t = now();
            assert!(t > prev);
            prev = t;
        }
    }

    #[test]
    fn observing_the_future_moves_the_clock() {
        let future = wall_ms() + 3_600_000;
        observe(future);
        assert!(now() > future);
        assert!(ahead_of_wall(future) > 3_500_000);
        assert_eq!(ahead_of_wall(0), 0);
    }

    #[test]
    fn seeded_from_stored_rows() {
        let c = Connection::open_in_memory().unwrap();
        let far = wall_ms() + 7_200_000;
        c.execute_batch("CREATE TABLE a(updated_at INTEGER); CREATE TABLE b(updated_at INTEGER);").unwrap();
        c.execute("INSERT INTO b VALUES (?1)", [far]).unwrap();
        seed(&c, &["a", "b"]).unwrap();
        assert!(now() > far);
    }
}
