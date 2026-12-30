# WebSec | Interactive ModSecurity inspector

Run `make live` from the repository root with Docker Compose v2 and GNU Make. Open [Education WebApp](http://localhost:18180/) and [WAF administration](http://localhost:18181/) in separate tabs. Use Education WebApp for search, creation and deletion. The default language is Vietnamese. Select EN in the top bar for English. Starred note IDs and the language choice stay in the current browser. Use WAF administration for traffic, audit exports and policy changes. Neither site embeds the other. Both ports bind to loopback. The inspector is a local single-user tool. Anyone with access to these ports can view the notebook or change the policy. Use non-sensitive data and keep these ports private.

## Education WebApp administrator

Run `make docs-admin` in your private WSL terminal after `make live`. Each call issues a fresh password for `admin` and revokes existing Education WebApp sessions. The operator sees the password once. Use this local account only. Avoid showing the terminal during a presentation.

Guests can read, search or create notes. Deletion requires an admin session. Choose Sign in on port 18180, then select Admin to sign out. The page keeps its temporary token in memory. Reloading clears the tab session. The server checks expiry after 30 minutes. The local app limits failed sign-in attempts to eight per minute across the instance. This account controls notes only. The separate WAF console remains a loopback-only operator tool.

Filter Live traffic by `/api/login`. Check the source of each decision. Invalid credentials return 401 from Education WebApp. A WAF intervention should show Blocked, its rule IDs and no app marker. Compare these with a successful 200 sign-in. For XSS pattern detection use Search. Use only practice data. Rule logs may include fragments of matched input.

## Use the inspector

1. Write a title and text in **New note**, then choose **Save note**. A successful save returns 201. Search for the title or use **Show all** to list the latest 100 notes. Sign in as admin to delete a note.
2. In **Live traffic**, compare the receipt with the transaction ID. Select a row to hold it, then choose **Resume live** to follow new activity. Filtering by ID, method, route, rule or decision also changes the JSON export.
3. In **WAF settings**, add a rule for **Text**, enter a word of your choice, choose **Deny** and apply. In blocking mode a matching note should receive a 403 and stay out of storage. Change the same rule to **Log** and save again. If no other rule intervenes, expect 201 and an audit match. Remove the rule with × and apply again.
4. Compare **Detection only** and **Blocking**. Detection only allows even a local deny match. The CRS inbound threshold accepts integers from 1 to 20. Direct local deny rules in blocking mode are independent of the anomaly score. The initial setting is blocking with threshold 5 and no custom rules.

The form sends your input to a real Nginx and ModSecurity gateway. The notebook runs separately on an internal network and stores notes in SQLite. Search uses a parameterized substring query with SQLite's default case folding. Input is displayed as text. The console has read-only access to the audit volume and has no Docker socket. Changes go through a constrained rule compiler, Nginx syntax validation and a live revision check. The active policy persists across restarts. If another window applied a revision, use **Reload active** before editing again.

## Built-in rules

Open **WAF settings** and scroll to **OWASP Core Rule Set**. The gateway exports IDs, descriptions and phases from its installed PL1 XSS and SQLi rules, plus HTTP rule 920350 and threshold rule 949110. Choose **View logs** to filter recent transactions for an exact rule ID. These built-in rules are read-only. Custom rules remain editable separately.

## Evidence and limits

- **Passed** means the notebook responded without a logged match. **Observed** means it responded with at least one match. **Blocked** requires a recorded intervention without the notebook marker. **App error** identifies an error returned by the notebook. **Unverified** indicates insufficient or inconsistent evidence. A missing record is never proof of a block. Correlate by ID.
- **941xxx** and **942xxx** are XSS and SQL injection rule families. **949110** is the inbound score evaluation. A tilde denotes an estimate. Local word rules do not contribute CRS points. The rule builder supports 20 case-insensitive rules on search, title or text. An adjacent letter, digit or underscore prevents a match. The renderer uses word boundaries and checks the neighbour explicitly at a leading or trailing hyphen. For example, cat matches Cat and cat-food, but not catalog, cat2 or cat_food. It accepts ASCII letters, digits, underscores and hyphens. The installed directives show the actual generated rules.
- The console shows up to 100 recent notebook API transactions from a bounded window of the audit logs. The transaction ID ends with the policy revision and threshold. Events can age out. The export contains the filtered history and current policy. Review it before sharing. Raw gateway logs can include user input.
- This tool covers this local notebook. It does not execute submitted SQL or markup. The inspector runs independently of the older four-service stack below.

| Command | Operation |
| --- | --- |
| `make live` | Start or rebuild all three services, wait for health checks and validate Nginx |
| `make live-status` | Show container health and port mappings |
| `make live-logs` | Follow service logs |
| `make live-stop` | Stop this stack and keep named volumes for notes, policy and logs |

## Optional classroom materials

This four-service classroom lab demonstrates how an HTTP request travels through Nginx, the ModSecurity connector, libmodsecurity v3 and OWASP Core Rule Set v4. A browser page and an interactive terminal show what the gateway detects, what it blocks and how to verify the result in the audit log.

Derived from [WAFBench_USTH](https://github.com/sptqb2006/WAFBench_USTH). The primary lesson covers XSS and SQL injection detection. The mock service and PostgreSQL remain available for the original lab. Neither is required to execute the examples on the static page.

### Start the classroom website

Use a local Linux or WSL shell with Docker Compose v2, GNU Make, Python 3.10+ and requests. Install Python dependencies in a virtual environment with `pip install -e .` if needed. The initial build requires access to the image registries and package repositories.

```bash
make up
make status
make verify
docker compose port waf-gateway 80
docker compose port vulnerable-app 3000
```

Run `make up` after updating the checkout so the application includes the new page and the gateway loads the teaching rule. If a prior demonstration is paused, exit that terminal session with Ctrl+C and let it restore the gateway first. The default loopback ports are 8080 and 8001. A fresh installation selects alternatives when necessary. Use the actual gateway address printed by the lesson.

1. In a second terminal in the same directory, run `make observe`. It displays recent request IDs, status codes, engine modes, actions, scores and rule IDs. Match the ID prefix to the presentation. Direct requests do not produce gateway records.
2. In the main terminal, run `make present`. Advance with Enter. At the last pause, keep blocking active and open the printed URL ending in `/public/lesson.html`.
3. Click each of the three buttons. Compare each browser status with its audit record. Press Enter once more in the terminal to restore the original gateway settings. Stop the observer with Ctrl+C.

See [the 15-minute presentation guide](docs/CLASSROOM.md) for the speaking notes and [the installation appendix](docs/MODSECURITY_INSTALL.md) for an alternative native setup. The classroom automation uses Docker Compose.

### What the demonstration measures

| Stage | Evidence to inspect |
| --- | --- |
| 00 · Architecture and installation | Live Nginx configuration check, connector and library versions, actual ports, active mode and profile |
| 01 · Direct baseline | Three HTTP 200 responses from Express, identical static HTML bytes, matching response IDs |
| 02a · Author a rule | Two otherwise identical requests. Only the opt-in header produces event 1000200. Both responses stay 200. |
| 02b · DetectionOnly | Normal reference plus two data-only examples. Look for 941xxx on the HTML example and 942xxx on the database example. All three should load. |
| 03 · Blocking | Repeat exactly the same three examples. The expected statuses at the default threshold are 200, 403 and 403. |
| 04 · Optional tuning | Two legitimate searches move from 403 to 200. The static page is checked again under C1. |

The example data consists of ordinary text, an inert JSON data element and a read-only SQL sentence. Express serves a fixed HTML file. It never runs that query, sends it to PostgreSQL or places its contents into the page. This demonstrates real CRS matches and interventions on the selected inputs. It does not demonstrate successful exploitation, prove a general protection rate or replace secure application code.

The terminal correlates each gateway request with a fresh audit record, checks mode, method, route, HTTP status and action, and requires the expected rule family and threshold event for each pattern. A 403 from an unrelated rule fails validation. A tilde indicates an estimated score. Logs can contain previous runs. After a rotation during a batch, repeat that batch.

### Classroom controls

| Command | Purpose |
| --- | --- |
| `make present` | Interactive core lesson, 11 observations |
| `make demo` | Core lesson without pauses |
| `make tuning` | Optional seven-observation comparison with C0 and C1 |
| `make rehearse` | All 18 observations, including tuning, without pauses |
| `make observe` / `make audit-log` | Filtered classroom view / general recent events |
| `make verify` | Compare the active gateway mode and profile with .env |
| `make mode-detection` / `make mode-blocking` | Select a persistent engine mode |
| `make profile-c0` / `make profile-c1` | Select a persistent rule profile |
| `make reload-waf` | Recreate the gateway from saved settings after a forced termination |
| `make test` | Existing offline parser and corpus checks |
| `make down` | Stop the lab and keep its data |

The presentation temporarily recreates only the gateway. It restores the original mode and profile on completion, error or Ctrl+C. Never start two presentations on the same Compose project. Do not use `make reset` unless you intend to replace the lab data. `make clean` deletes the project volumes.

### Implementation

- [Website](app/public/lesson.html) and [fixed examples](app/public/lesson.json)
- [Gateway build](gateway/Dockerfile), [proxy](gateway/nginx.conf) and [runtime configuration](gateway/entrypoint-wafbench.sh)
- [Teaching rule](gateway/modsec/rules/classroom.conf) and [C1 scoped exclusions](gateway/modsec/rules/exclusions_c1.conf)
- [Presentation](scripts/present_demo.py), [audit window](scripts/audit_window.py) and [parser](scripts/audit_parser.py)

The original broader corpus remains separate from the classroom page. Docker keeps two 5 MB log files per service. The gateway checks its audit log at startup and every minute, retaining two archives at a default rotation threshold of 8 MiB. Concurrent writes can race with copy-and-truncate rotation. This local installation is intended for classroom use.
