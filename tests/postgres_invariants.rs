use authodom_backend::roles::store::PgRoleStore;
use sqlx::{PgPool, Row};

#[sqlx::test(migrations = "./migrations")]
async fn role_store_maps_seeded_role_and_permissions(pool: PgPool) {
    let store = PgRoleStore::new(pool);

    let admin = store
        .find_by_name("ADMIN")
        .await
        .expect("role query must succeed")
        .expect("admin role must be seeded");

    assert_eq!(admin.name, "admin");
    assert!(admin.is_system);
    assert_eq!(admin.permissions.len(), 7);
    assert!(
        admin
            .permissions
            .iter()
            .any(|permission| permission.as_str() == "roles:readall")
    );
    assert!(
        admin
            .permissions
            .iter()
            .any(|permission| permission.as_str() == "users:assign_role")
    );

    let by_id = store
        .find_by_id(admin.id)
        .await
        .expect("role query by id must succeed")
        .expect("admin role must exist");
    assert_eq!(by_id, admin);

    let roles = store.list().await.expect("role list must succeed");
    assert_eq!(roles, vec![admin]);
}

#[sqlx::test(migrations = "./migrations")]
async fn database_enforces_rbac_and_user_role_invariants(pool: PgPool) {
    let missing_role = sqlx::query("INSERT INTO users (issuer, subject) VALUES ($1, $2)")
        .bind("http://issuer.example/")
        .bind("subject-without-role")
        .execute(&pool)
        .await
        .expect_err("a user without a role must be rejected");
    assert_eq!(database_code(&missing_role).as_deref(), Some("23502"));

    let invalid_permission = sqlx::query("INSERT INTO permissions (code) VALUES ($1)")
        .bind("Users:INVALID")
        .execute(&pool)
        .await
        .expect_err("an invalid permission code must be rejected");
    assert_eq!(database_code(&invalid_permission).as_deref(), Some("23514"));

    let admin_id: uuid::Uuid = sqlx::query("SELECT id FROM roles WHERE name = 'admin'")
        .fetch_one(&pool)
        .await
        .expect("admin role must exist")
        .get("id");

    sqlx::query(
        "INSERT INTO users (issuer, subject, status, role_id) VALUES ($1, $2, 'active', $3)",
    )
    .bind("http://issuer.example/")
    .bind("stable-subject")
    .bind(admin_id)
    .execute(&pool)
    .await
    .expect("valid user must be inserted");

    let duplicate_identity = sqlx::query(
        "INSERT INTO users (issuer, subject, status, role_id) VALUES ($1, $2, 'active', $3)",
    )
    .bind("http://issuer.example/")
    .bind("stable-subject")
    .bind(admin_id)
    .execute(&pool)
    .await
    .expect_err("the same external identity must be unique");
    assert_eq!(database_code(&duplicate_identity).as_deref(), Some("23505"));

    let delete_assigned_role = sqlx::query("DELETE FROM roles WHERE id = $1")
        .bind(admin_id)
        .execute(&pool)
        .await
        .expect_err("an assigned role must not be deleted");
    assert_eq!(
        database_code(&delete_assigned_role).as_deref(),
        Some("23503")
    );

    let invalid_status = sqlx::query("UPDATE users SET status = 'unknown' WHERE subject = $1")
        .bind("stable-subject")
        .execute(&pool)
        .await
        .expect_err("unknown user states must be rejected");
    assert_eq!(database_code(&invalid_status).as_deref(), Some("22P02"));

    sqlx::raw_sql(include_str!("../migrations/0002_seed_rbac.sql"))
        .execute(&pool)
        .await
        .expect("RBAC seed must be safe to replay");
    sqlx::raw_sql(include_str!(
        "../migrations/0003_seed_role_catalog_permissions.sql"
    ))
    .execute(&pool)
    .await
    .expect("RBAC seed must be safe to replay");

    let admin_count: i64 = sqlx::query_scalar("SELECT count(*) FROM roles WHERE name = 'admin'")
        .fetch_one(&pool)
        .await
        .expect("role count must succeed");
    let permission_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM role_permissions rp JOIN roles r ON r.id = rp.role_id WHERE r.name = 'admin'",
    )
    .fetch_one(&pool)
    .await
    .expect("permission count must succeed");

    assert_eq!(admin_count, 1);
    assert_eq!(permission_count, 7);
}

fn database_code(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(std::borrow::Cow::into_owned)
}
