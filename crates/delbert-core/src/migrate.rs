//! Schema migrations (`crates/delbert-core/migrations`), run at start as the schema owner.

use anyhow::Context;
use sqlx::{PgPool, migrate::Migrator};

static MIGRATOR: Migrator = sqlx::migrate!();

/// Migrations whose text changed after they had been applied somewhere, with the SHA-384 of the
/// old text. Only for changes that leave the same schema behind: a database that ran the old text
/// is up to date and takes the new checksum, where sqlx would refuse to start.
///
/// 5: `CREATE ROLE delbert_app` is skipped when the role exists (2026-12-24).
const REWRITTEN: [(i64, &str); 1] = [(5, "b3288b062ed9220f7b947188f8906464500378587d8a0f10c177d77fc650fc0adbe5bde0bb2b53cbd3b842a646f45b5d")];

/// Bring the schema up to date. `pool` is connected as the schema owner.
pub async fn run(pool: &PgPool) -> anyhow::Result<()> {
    let known: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL").fetch_one(pool).await?;
    if known {
        for (version, old) in REWRITTEN {
            let current = MIGRATOR.iter().find(|m| m.version == version).context("a rewritten migration is missing")?;
            sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = $2 AND checksum = decode($3, 'hex')")
                .bind(current.checksum.as_ref())
                .bind(version)
                .bind(old)
                .execute(pool)
                .await?;
        }
    }
    MIGRATOR.run(pool).await?;
    Ok(())
}
