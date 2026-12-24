//! The first start on a PostgreSQL that somebody else administers, and databases of older versions.

use sqlx::{PgPool, postgres::PgPoolOptions};

/// The text of migration 5 before it was rewritten.
const OLD_5: &str = "b3288b062ed9220f7b947188f8906464500378587d8a0f10c177d77fc650fc0adbe5bde0bb2b53cbd3b842a646f45b5d";

#[sqlx::test(migrations = false)]
async fn an_owner_without_createrole_migrates_and_an_old_database_is_taken_over(pool: PgPool) {
    // What docs/install.md tells the administrator to create. Roles belong to the whole cluster:
    // other tests may have made them.
    for role in ["delbert_app NOLOGIN", "delbert_plain_owner NOLOGIN"] {
        let name = role.split(' ').next().unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DO $$ BEGIN CREATE ROLE {role}; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$")))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    let db: String = sqlx::query_scalar("SELECT current_database()").fetch_one(&pool).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("ALTER DATABASE \"{db}\" OWNER TO delbert_plain_owner"))).execute(&pool).await.unwrap();
    // The same database, with every statement run as that owner.
    let options = (*pool.connect_options()).clone().options([("role", "delbert_plain_owner")]);
    let owner = PgPoolOptions::new().max_connections(1).connect_with(options).await.unwrap();
    assert!(sqlx::query("CREATE ROLE delbert_never").execute(&owner).await.unwrap_err().to_string().contains("permission denied"));

    delbert_core::migrate::run(&owner).await.unwrap();

    let checksum = "SELECT encode(checksum, 'hex') FROM _sqlx_migrations WHERE version = 5";
    let current: String = sqlx::query_scalar(checksum).fetch_one(&owner).await.unwrap();
    assert_ne!(current, OLD_5);
    // A database of an older version carries the old checksum: it is taken over, not refused.
    sqlx::query("UPDATE _sqlx_migrations SET checksum = decode($1, 'hex') WHERE version = 5").bind(OLD_5).execute(&owner).await.unwrap();
    delbert_core::migrate::run(&owner).await.unwrap();
    assert_eq!(sqlx::query_scalar::<_, String>(checksum).fetch_one(&owner).await.unwrap(), current);
    // Any other text is still refused.
    sqlx::query("UPDATE _sqlx_migrations SET checksum = '\\x00' WHERE version = 5").execute(&owner).await.unwrap();
    assert!(delbert_core::migrate::run(&owner).await.is_err());
}
