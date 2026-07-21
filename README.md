# Authodom backend

Backend Rust/Axum di Authodom. Lo stato attuale dell'MVP include:

- configurazione stratificata `file < .env < environment di sistema`;
- server Axum con request ID, tracing, liveness e readiness;
- pool PostgreSQL con SQLx;
- migrazioni complete dello schema iniziale e seed RBAC;
- client OIDC con discovery, cache JWKS e validazione JWT fail-closed;
- BFF browser con login OIDC, callback, sessione opaca locale, refresh server-side e logout;
- endpoint applicativi autenticati `GET /api/me` e `GET /api/v1/roles`;
- authorization layer permission-based con deny-by-default sugli endpoint protetti;
- audit trail minimo per login, refresh, logout e revoca sessione;
- infrastruttura locale PostgreSQL + Rauthy tramite Docker Compose;
- comando Rust dedicato alle migrazioni.

Il provisioning utenti verso Rauthy e il CRUD utenti completo restano incrementi successivi. Rauthy è già disponibile localmente per configurare e verificare l'integrazione OIDC.

## Prerequisiti

- Rust compatibile con il `rust-version` indicato in `Cargo.toml`;
- Docker Engine o Docker Desktop con Docker Compose v2;
- porte locali libere:
  - `3000` per Authodom;
  - `5432` per PostgreSQL;
  - `8080` per Rauthy.

Verificare che il daemon Docker sia attivo:

```bash
docker info
```

Su macOS, se il comando non riesce a collegarsi al socket Docker, avviare Docker Desktop e attendere che il motore sia pronto.

Tutti i comandi seguenti devono essere eseguiti da `authodom_backend`:

```bash
cd /Users/joshuagame/Dev/rust/axum_tests/authodom/authodom_backend
```

## 1. Configurazione di sviluppo

Il repository contiene un `.env` pronto per lo sviluppo locale con credenziali esclusivamente dimostrative. Se il file non è presente, ricrearlo da:

```bash
cp .env.example .env
```

La configurazione base è in `config/development.toml`. La precedenza è:

1. file TOML;
2. valori caricati da `.env`;
3. variabili d'ambiente già presenti nel sistema/processo.

Le variabili annidate usano il separatore doppio underscore, ad esempio:

```bash
AUTHODOM__DATABASE__MAX_CONNECTIONS=20 cargo run
```

`dotenvy` non sovrascrive variabili già presenti, quindi l'env di sistema mantiene la precedenza su `.env`.

Per OIDC/JWT, il backend configura anche timeout HTTP verso il provider, TTL della cache JWKS, clock skew ammesso, finestra minima residua prima della scadenza e allowlist degli algoritmi di firma accettati.

La configurazione locale dell'Identity Provider è in `config/rauthy.toml` ed è montata in sola lettura nel container. Contiene chiavi generate appositamente per lo sviluppo: non devono essere riutilizzate in ambienti condivisi o di produzione.

## 2. Avvio dell'infrastruttura

Il file `docker-compose.yml` avvia soltanto PostgreSQL e Rauthy. Il backend non è incluso e viene eseguito con Cargo.

```bash
docker compose up -d
```

Controllare lo stato:

```bash
docker compose ps
```

Attendere che PostgreSQL risulti `healthy`. Per seguire il primo avvio di Rauthy:

```bash
docker compose logs -f rauthy
```

Al primo avvio Rauthy stampa una sola volta la password generata per `admin@localhost`. Conservarla e aprire:

- Rauthy: [http://localhost:8080](http://localhost:8080)
- Admin UI: [http://localhost:8080/auth/v1/admin](http://localhost:8080/auth/v1/admin)

Rauthy usa il proprio volume Hiqlite, mentre PostgreSQL è riservato allo schema Authodom. I due sistemi non condividono tabelle.

## 3. Esecuzione delle migrazioni

Le migrazioni sono applicate dal binario Rust dedicato; non è necessario installare `sqlx-cli`:

```bash
cargo run --bin migrate
```

Il comando:

- si connette usando `AUTHODOM__DATABASE__URL`;
- applica in ordine i file in `migrations/`;
- crea schema, vincoli, indici e trigger;
- inserisce il Role `admin` e i permessi iniziali;
- è sicuro da rieseguire: SQLx registra le migrazioni già applicate.

La regola User-Role è applicata dal database: `users.role_id` è obbligatorio e usa `ON DELETE RESTRICT`.

## 4. Bootstrap locale del client Rauthy

Prima del login browser, creare o aggiornare in Rauthy il client OIDC usato da Authodom. Il backend fornisce un helper che stampa il manifesto desiderato in base alla configurazione attiva:

```bash
cargo run --bin bootstrap_rauthy
```

Il comando genera un JSON con:

- `client_id`;
- `redirect_uris`;
- `post_logout_redirect_uris`;
- scope richiesti;
- grant types previsti;
- audience applicativa.

Usare quel manifesto come checklist nell'admin UI di Rauthy. Il secret del client deve coincidere con `AUTHODOM__OIDC__CLIENT_SECRET` nel `.env`.

Limite attuale intenzionale: l'automazione via API amministrativa Rauthy non è ancora implementata, perché prima vogliamo fissare il contratto Swagger reale della versione pin-nata `0.35.2`.

Per il browser login dell'MVP, serve anche un utente locale Authodom già associato alla coppia `(issuer, subject)` emessa da Rauthy. Il provisioning automatico di questo mapping arriverà in un incremento successivo.

## 5. Avvio dell'applicazione

Dopo le migrazioni:

```bash
cargo run
```

Il server è disponibile su `http://127.0.0.1:3000`.

Verificare la liveness:

```bash
curl -i http://127.0.0.1:3000/health/live
```

Verificare la readiness, che interroga PostgreSQL:

```bash
curl -i http://127.0.0.1:3000/health/ready
```

Entrambe devono rispondere `200 OK`. Se PostgreSQL non è disponibile, la readiness risponde `503 Service Unavailable` con `application/problem+json`.

## 6. Endpoint principali già disponibili

- `GET /health/live`
- `GET /health/ready`
- `GET /api/auth/login`
- `GET /api/auth/callback`
- `GET /api/auth/session`
- `GET /api/me`
- `POST /api/auth/logout`
- `GET /api/v1/roles` (richiede permission `roles:readall`)

`GET /api/me` restituisce il principal applicativo corrente con ruolo singolo ed elenco permessi effettivi derivati dal ruolo.

## 7. Comandi di qualità

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

I test annotati con `#[sqlx::test]` leggono `DATABASE_URL` dal `.env`, creano un database PostgreSQL temporaneo per ciascun caso e lo eliminano alla fine. PostgreSQL deve quindi essere attivo e l'utente configurato deve poter creare database. I test verificano anche:

- mapping SQLx di Role e Permissions;
- discovery OIDC, validazione JWT e rotazione JWKS;
- idempotenza del seed RBAC;
- unicità di `(issuer, subject)`;
- obbligatorietà di `users.role_id`;
- impossibilità di cancellare un Role assegnato;
- rifiuto di permessi e stati utente non validi.

## 8. Arresto e reset dell'infrastruttura

Arrestare i container conservando i dati:

```bash
docker compose down
```

Per eliminare anche i volumi e ripartire da zero:

```bash
docker compose down --volumes
```

Quest'ultimo comando cancella definitivamente database Authodom, configurazione Rauthy, utenti e password amministrativa generata.

## 9. Dockerfile applicativo

Il `Dockerfile` produce i binari release dell'app e delle migrazioni, ma non viene usato dal Compose di sviluppo. Può essere verificato con:

```bash
docker build -t authodom-backend:dev .
```

In un deployment containerizzato reale, tutte le configurazioni sensibili del file `config/production.toml` devono essere sovrascritte tramite secret/env; i valori `replace-me` non sono utilizzabili.
