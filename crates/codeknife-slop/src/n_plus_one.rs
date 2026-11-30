//! Database receiver and SQL-text recognition for looped query execution.

pub(crate) fn is_database_loop_call(callee: &str, call_txt: &str) -> bool {
    if callee.starts_with("sqlx::query")
        || callee.ends_with(".findOne")
        || callee.ends_with(".findUnique")
        || callee == "cursor.execute"
    {
        return true;
    }
    (callee.ends_with(".query") || callee.ends_with(".execute"))
        && (has_db_receiver(callee) || contains_sql_verb(call_txt))
}

fn has_db_receiver(callee: &str) -> bool {
    const DB_RECEIVERS: &str = "db conn connection pool tx trx txn transaction sql stmt statement cursor cur session knex prisma drizzle sqlite pg postgres mysql client repo repository store query_builder sqlx database engine";
    let receiver = callee
        .rsplit_once(".query")
        .or_else(|| callee.rsplit_once(".execute"))
        .map(|(recv, _)| recv)
        .unwrap_or("");
    let segment = receiver
        .rsplit(['.', ':'])
        .next()
        .unwrap_or(receiver)
        .to_ascii_lowercase();
    DB_RECEIVERS.split_whitespace().any(|db| db == segment)
}

fn contains_sql_verb(call_txt: &str) -> bool {
    let upper = call_txt.to_ascii_uppercase();
    ["SELECT ", "INSERT ", "UPDATE ", "DELETE "]
        .iter()
        .any(|kw| upper.contains(kw))
}
