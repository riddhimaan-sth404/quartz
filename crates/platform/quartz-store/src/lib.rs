//! Durable SQLite WAL store with transactional outbox, idempotency records,
//! and rebuildable derived projections (§15.3, §34, INV-12, INV-13, INV-15).

use std::path::Path;

use quartz_audit::{AuditChain, AuditEventEnvelope, EventAuthority};
use quartz_domain::DomainRecord;
use quartz_types::{
    ArtifactId, CommandId, DomainId, ErrorClass, ExecutionId, GenerationId, PrincipalId, ProjectId,
    QuartzError, QuartzResult, WorkspaceId,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

/// Persisted command execution state for idempotency and restart recovery (§8.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandRecord {
    pub command_id: CommandId,
    pub idempotency_key: String,
    pub operation_digest: String,
    pub status: String,
    pub response_json: Option<String>,
}

/// Authoritative SQLite WAL store (§15.3, §34).
pub struct PlatformStore {
    conn: Connection,
}

/// Coordination metadata referring to objects owned by their platform services.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectRecord {
    pub id: ProjectId,
    pub owner: PrincipalId,
    pub name: String,
    pub repositories: Vec<String>,
    pub workspaces: Vec<WorkspaceId>,
    pub environments: Vec<GenerationId>,
    pub artifacts: Vec<ArtifactId>,
    pub executions: Vec<ExecutionId>,
}

impl PlatformStore {
    /// Open or create a SQLite store at `path` with WAL mode and FULL durability.
    pub fn open(path: impl AsRef<Path>) -> QuartzResult<Self> {
        let conn = Connection::open(path).map_err(sqlite_err)?;
        Self::init(conn)
    }

    /// Open an in-memory SQLite store (for fast deterministic tests).
    pub fn open_in_memory() -> QuartzResult<Self> {
        let conn = Connection::open_in_memory().map_err(sqlite_err)?;
        Self::init(conn)
    }

    /// Inspect an existing database without creating it or migrating its schema.
    pub fn open_read_only(path: impl AsRef<Path>) -> QuartzResult<Self> {
        let p = path.as_ref();
        if let Ok(conn) = Connection::open_with_flags(p, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            && conn
                .query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
                .is_ok()
        {
            return Ok(Self { conn });
        }
        let uri = format!("file:{}?immutable=1", p.display());
        let conn = Connection::open_with_flags(
            uri,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(sqlite_err)?;
        Ok(Self { conn })
    }

    fn init(mut conn: Connection) -> QuartzResult<Self> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS audit_events (
                sequence INTEGER NOT NULL,
                authority TEXT NOT NULL,
                event_id TEXT NOT NULL UNIQUE,
                envelope_json TEXT NOT NULL,
                PRIMARY KEY (authority, sequence)
            );

            CREATE TABLE IF NOT EXISTS outbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                published INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS domains (
                domain_id TEXT PRIMARY KEY,
                record_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS projects (
                project_id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL,
                record_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS projects_by_owner ON projects(owner_id, project_id);
            CREATE TABLE IF NOT EXISTS local_project_principals (
                uid INTEGER PRIMARY KEY,
                principal_id TEXT NOT NULL UNIQUE
            );

            CREATE TABLE IF NOT EXISTS commands (
                command_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL,
                response_json TEXT
            );

            CREATE TABLE IF NOT EXISTS scoped_commands (
                command_id TEXT NOT NULL PRIMARY KEY,
                principal_id TEXT NOT NULL,
                execution_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                operation_digest TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('InProgress','Committed','Failed')),
                response_json TEXT,
                UNIQUE (principal_id, execution_id, idempotency_key)
            );
            ",
        )
        .map_err(sqlite_err)?;

        // Earlier stores used one sequence counter for both independent chains.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        let legacy: bool = tx
            .query_row(
                "SELECT pk = 0 FROM pragma_table_info('audit_events') WHERE name = 'authority'",
                [],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        if legacy {
            tx.execute_batch(
                "CREATE TABLE audit_events_v2 (
                    sequence INTEGER NOT NULL, authority TEXT NOT NULL,
                    event_id TEXT NOT NULL UNIQUE, envelope_json TEXT NOT NULL,
                    PRIMARY KEY (authority, sequence)
                 );
                 INSERT INTO audit_events_v2 (sequence, authority, event_id, envelope_json)
                    SELECT sequence, authority, event_id, envelope_json FROM audit_events;
                 DROP TABLE audit_events;
                 ALTER TABLE audit_events_v2 RENAME TO audit_events;",
            )
            .map_err(sqlite_err)?;
        }
        tx.commit().map_err(sqlite_err)?;
        Ok(Self { conn })
    }

    /// Atomically commit a Domain state update, its durable audit event, and an outbox row (§15.3).
    pub fn commit_domain_and_event(
        &mut self,
        domain: &DomainRecord,
        event: &AuditEventEnvelope,
    ) -> QuartzResult<()> {
        let domain_json = serde_json::to_string(domain).map_err(json_err)?;
        let event_json = serde_json::to_string(event).map_err(json_err)?;

        let tx = self.conn.transaction().map_err(sqlite_err)?;
        tx.execute(
            "INSERT INTO domains (domain_id, record_json) VALUES (?1, ?2)
             ON CONFLICT(domain_id) DO UPDATE SET record_json = excluded.record_json",
            params![domain.id.to_string(), domain_json],
        )
        .map_err(sqlite_err)?;

        tx.execute(
            "INSERT INTO audit_events (sequence, authority, event_id, envelope_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                event.sequence as i64,
                format!("{:?}", event.authority),
                event.event_id.to_string(),
                event_json,
            ],
        )
        .map_err(sqlite_err)?;

        tx.execute(
            "INSERT INTO outbox (event_id, published) VALUES (?1, 0)",
            params![event.event_id.to_string()],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    /// Append an audit event and outbox row without modifying a domain projection.
    pub fn append_event(&mut self, event: &AuditEventEnvelope) -> QuartzResult<()> {
        let event_json = serde_json::to_string(event).map_err(json_err)?;
        let tx = self.conn.transaction().map_err(sqlite_err)?;
        tx.execute(
            "INSERT INTO audit_events (sequence, authority, event_id, envelope_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                event.sequence as i64,
                format!("{:?}", event.authority),
                event.event_id.to_string(),
                event_json,
            ],
        )
        .map_err(sqlite_err)?;
        tx.execute(
            "INSERT INTO outbox (event_id, published) VALUES (?1, 0)",
            params![event.event_id.to_string()],
        )
        .map_err(sqlite_err)?;
        tx.commit().map_err(sqlite_err)?;
        Ok(())
    }

    /// Load and verify the persisted audit chain for an authority (INV-12).
    pub fn load_audit_chain(&self, authority: EventAuthority) -> QuartzResult<AuditChain> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT envelope_json FROM audit_events WHERE authority = ?1 ORDER BY sequence ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![format!("{authority:?}")], |row| {
                let raw: String = row.get(0)?;
                Ok(raw)
            })
            .map_err(sqlite_err)?;

        let mut records = Vec::new();
        for row in rows {
            let raw = row.map_err(sqlite_err)?;
            let env: AuditEventEnvelope = serde_json::from_str(&raw).map_err(json_err)?;
            records.push(env);
        }
        AuditChain::from_records(authority, records)
    }

    pub fn load_domains(&self) -> QuartzResult<Vec<DomainRecord>> {
        let mut stmt = self
            .conn
            .prepare("SELECT record_json FROM domains")
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let raw = row.map_err(sqlite_err)?;
            out.push(serde_json::from_str(&raw).map_err(json_err)?);
        }
        Ok(out)
    }

    pub fn get_domain(&self, id: DomainId) -> QuartzResult<Option<DomainRecord>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT record_json FROM domains WHERE domain_id = ?1",
                params![id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s).map_err(json_err)?)),
            None => Ok(None),
        }
    }

    /// Resolve the authenticated local Unix account to a stable project principal.
    pub fn local_project_principal(&self, uid: u32) -> QuartzResult<PrincipalId> {
        let candidate = PrincipalId::new();
        self.conn
            .execute(
                "INSERT INTO local_project_principals (uid, principal_id)
             VALUES (?1, ?2) ON CONFLICT(uid) DO NOTHING",
                params![uid, candidate.as_uuid().to_string()],
            )
            .map_err(sqlite_err)?;
        let principal: String = self
            .conn
            .query_row(
                "SELECT principal_id FROM local_project_principals WHERE uid = ?1",
                params![uid],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        PrincipalId::parse(&principal)
            .map_err(|err| QuartzError::new(ErrorClass::ArtifactIntegrityFailed, err.to_string()))
    }

    /// Create a project after the platform has authenticated its owner.
    pub fn insert_project(&self, project: &ProjectRecord) -> QuartzResult<()> {
        if project.name.trim().is_empty() {
            return Err(QuartzError::new(
                ErrorClass::InvalidInput,
                "project name is required",
            ));
        }
        let count = self
            .conn
            .execute(
                "INSERT INTO projects (project_id, owner_id, record_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(project_id) DO NOTHING",
                params![
                    project.id.to_string(),
                    project.owner.to_string(),
                    serde_json::to_string(project).map_err(json_err)?
                ],
            )
            .map_err(sqlite_err)?;
        if count == 0 {
            return Err(QuartzError::new(
                ErrorClass::ObjectConflict,
                "project already exists",
            ));
        }
        Ok(())
    }

    /// Read projections scoped to the authenticated owner.
    pub fn list_projects(&self, owner: PrincipalId) -> QuartzResult<Vec<ProjectRecord>> {
        let mut statement = self
            .conn
            .prepare("SELECT record_json FROM projects WHERE owner_id = ?1 ORDER BY project_id")
            .map_err(sqlite_err)?;
        let rows = statement
            .query_map(params![owner.to_string()], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;
        rows.map(|row| serde_json::from_str(&row.map_err(sqlite_err)?).map_err(json_err))
            .collect()
    }

    pub fn project_page(
        &self,
        owner: PrincipalId,
        after: Option<ProjectId>,
    ) -> QuartzResult<Vec<ProjectRecord>> {
        let mut statement = self
            .conn
            .prepare(
                "SELECT record_json FROM projects WHERE owner_id = ?1 AND project_id > ?2
             ORDER BY project_id LIMIT 64",
            )
            .map_err(sqlite_err)?;
        let after = after.map(|id| id.to_string()).unwrap_or_default();
        let rows = statement
            .query_map(params![owner.to_string(), after], |row| {
                row.get::<_, String>(0)
            })
            .map_err(sqlite_err)?;
        rows.map(|row| serde_json::from_str(&row.map_err(sqlite_err)?).map_err(json_err))
            .collect()
    }

    pub fn get_project(
        &self,
        owner: PrincipalId,
        id: ProjectId,
    ) -> QuartzResult<Option<ProjectRecord>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT record_json FROM projects WHERE owner_id = ?1 AND project_id = ?2",
                params![owner.to_string(), id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        raw.map(|raw| serde_json::from_str(&raw).map_err(json_err))
            .transpose()
    }

    /// Reserve the key before any effect. Another worker or retry observes the
    /// receipt, including after a crash between dispatch and finalization.
    pub fn reserve_command(
        &mut self,
        command_id: CommandId,
        principal: PrincipalId,
        execution: Option<ExecutionId>,
        key: &str,
        digest: &str,
    ) -> QuartzResult<Option<CommandRecord>> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        // Old receipts lack the principal and payload needed for a safe replay.
        let legacy: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM commands WHERE idempotency_key=?1 OR command_id=?2)",
                params![key, command_id.to_string()],
                |r| r.get(0),
            )
            .map_err(sqlite_err)?;
        if legacy {
            return Err(QuartzError::new(
                ErrorClass::RecoveryRequired,
                "legacy command needs reconciliation",
            ));
        }
        let existing = find_command(&tx, principal, execution, key)?;
        if let Some(ref record) = existing {
            if record.operation_digest != digest {
                return Err(QuartzError::new(
                    ErrorClass::ObjectConflict,
                    "key already used for another operation",
                ));
            }
        } else {
            let inserted = tx
                .execute(
                    "INSERT INTO scoped_commands
                 (command_id,principal_id,execution_id,idempotency_key,operation_digest,status)
                 VALUES (?1,?2,?3,?4,?5,'InProgress') ON CONFLICT(command_id) DO NOTHING",
                    params![
                        command_id.to_string(),
                        principal.to_string(),
                        execution.map(|e| e.to_string()).unwrap_or_default(),
                        key,
                        digest
                    ],
                )
                .map_err(sqlite_err)?;
            if inserted != 1 {
                return Err(QuartzError::new(
                    ErrorClass::ObjectConflict,
                    "command ID already in use",
                ));
            }
        }
        tx.commit().map_err(sqlite_err)?;
        Ok(existing)
    }

    pub fn find_command_by_idempotency(
        &self,
        principal: PrincipalId,
        execution: Option<ExecutionId>,
        key: &str,
    ) -> QuartzResult<Option<CommandRecord>> {
        find_command(&self.conn, principal, execution, key)
    }

    pub fn finish_command(
        &self,
        command: CommandId,
        success: bool,
        result_json: &str,
    ) -> QuartzResult<()> {
        let count = self.conn.execute(
            "UPDATE scoped_commands SET status=?1,response_json=?2 WHERE command_id=?3 AND status='InProgress'",
            params![if success { "Committed" } else { "Failed" }, result_json, command.to_string()],
        ).map_err(sqlite_err)?;
        if count != 1 {
            return Err(QuartzError::new(
                ErrorClass::RecoveryRequired,
                "missing pending command receipt",
            ));
        }
        Ok(())
    }

    pub fn count_pending_outbox(&self) -> QuartzResult<usize> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM outbox WHERE published = 0", [], |r| {
                r.get(0)
            })
            .map_err(sqlite_err)?;
        Ok(count as usize)
    }
}

fn find_command(
    conn: &Connection,
    principal: PrincipalId,
    execution: Option<ExecutionId>,
    key: &str,
) -> QuartzResult<Option<CommandRecord>> {
    let row: Option<(String, String, String, Option<String>)> = conn
        .query_row(
            "SELECT command_id,operation_digest,status,response_json FROM scoped_commands
         WHERE principal_id=?1 AND execution_id=?2 AND idempotency_key=?3",
            params![
                principal.to_string(),
                execution.map(|e| e.to_string()).unwrap_or_default(),
                key
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(sqlite_err)?;
    row.map(|(id, operation_digest, status, response_json)| {
        let command_id = CommandId::parse(id.strip_prefix("cmd_").unwrap_or(&id)).map_err(|e| {
            QuartzError::new(ErrorClass::InvalidInput, format!("bad command ID: {e}"))
        })?;
        Ok(CommandRecord {
            command_id,
            operation_digest,
            status,
            response_json,
            idempotency_key: key.into(),
        })
    })
    .transpose()
}

fn sqlite_err(e: rusqlite::Error) -> QuartzError {
    QuartzError::new(ErrorClass::BackendUnavailable, format!("sqlite error: {e}"))
}

fn json_err(e: serde_json::Error) -> QuartzError {
    QuartzError::new(ErrorClass::InvalidInput, format!("json error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use quartz_audit::PlatformEventKind;
    use quartz_types::{CorrelationId, StateClass};

    #[test]
    fn project_index_is_owner_scoped() {
        let store = PlatformStore::open_in_memory().unwrap();
        let project = ProjectRecord {
            id: ProjectId::new(),
            owner: PrincipalId::new(),
            name: "Quartz".into(),
            repositories: Vec::new(),
            workspaces: vec![WorkspaceId::new()],
            environments: Vec::new(),
            artifacts: Vec::new(),
            executions: Vec::new(),
        };
        store.insert_project(&project).unwrap();
        assert!(store.list_projects(PrincipalId::new()).unwrap().is_empty());
        assert_eq!(
            store.list_projects(project.owner).unwrap(),
            vec![project.clone()]
        );
        assert_eq!(
            store.insert_project(&project).unwrap_err().class,
            ErrorClass::ObjectConflict
        );
    }

    #[test]
    fn legacy_audit_survives_independent_runtime_sequence() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY,
            authority TEXT NOT NULL, event_id TEXT NOT NULL UNIQUE, envelope_json TEXT NOT NULL)",
        )
        .unwrap();
        let event = |authority| {
            AuditChain::new(authority)
                .append(
                    PlatformEventKind::ExecutionStarted,
                    CorrelationId::new(),
                    StateClass::Domain,
                    serde_json::json!({}),
                )
                .unwrap()
        };
        let platform = event(EventAuthority::PlatformAudit);
        conn.execute(
            "INSERT INTO audit_events VALUES (1, 'PlatformAudit', ?1, ?2)",
            params![
                platform.event_id.to_string(),
                serde_json::to_string(&platform).unwrap()
            ],
        )
        .unwrap();
        let mut store = PlatformStore::init(conn).unwrap();
        let runtime = event(EventAuthority::RuntimeEvents);
        store.append_event(&runtime).unwrap();
        for expected in [platform, runtime] {
            let chain = store.load_audit_chain(expected.authority).unwrap();
            assert_eq!(chain.records(), &[expected]);
        }
    }
}
