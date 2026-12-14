# Sprint 2 planning (milestone M6.1, "Operator setup")

Date: 2026-12-13 | PO: manager | SM: scrum | Integration branch: `m6.1`
Source: D-24, D-29, T-191 design section 9. Detail and DoR check: `refinement.md`.
Commitment, order and descope order are the PO's (D-29); waves are the SM's proposal.

**Sprint goal (D-29):** an operator can check, create and hand a configuration to a client
without hand-editing files or moving a secret through a terminal, argument or environment
variable.

## Committed stories

| Story | Pts | Owner (role) | QA | Security gate | Ready? |
|-------|-----|--------------|----|---------------|--------|
| T-192 CLI skeleton and gates | 3 | dev | T-201 | yes (grep gate, `main`) | yes |
| T-193 `doctor` offline | 5 | dev | T-201 | yes (reads the secret) | G-1, G-2 |
| T-194 `doctor --online` | 5 | dev | T-201 | yes | G-2 |
| T-195 `print-client-config` | 3 | dev | T-201 | yes | V-3 |
| T-196 Intake and writer | 5 | dev | T-201 | yes, before merge (High) | G-3, G-4 |
| T-197 `token import` | 5 | dev | T-201 | yes, before merge (High) | V-1, G-3, G-5 |
| T-198 `init` | 5 | dev | T-201 | yes, before merge (High) | G-3 |
| T-199 Lab script | 5 | dev | T-201 | yes, before merge (High) | V-1, V-4, V-6 |
| T-200 Docs | 2 | docs | verify (RA-02) | review of security text | AC to confirm |
| T-201 QA sweep and parity | 5 | qa | - | evidence to gate | G-6 |
| T-202 Security review | 3 | sec | - | is the gate | yes |

Committed points: **46** | Velocity: 44 (Sprint 1 only).

## Waves

WIP limit 5; aim for 2 to 3 agents. A developer story counts as closed only after its
Security review.

| Wave | Stories | Agents | Start condition |
|------|---------|--------|-----------------|
| 0 | T-192 (only code story); Security starts V-1 and V-3 source and document checks, gives the user the node commands below | dev, sec | now; branch `m6.1-T-192-cli-skeleton` exists with no commit at time of writing |
| 1 | T-193, T-196; T-202 reviews | 2 dev, sec | T-192 reviewed and merged. Both touch secret rules near `auth.py`: merge T-193 first (SM) |
| 2 | T-197, T-194; then T-195 in the first free slot | 2 dev, sec | T-196 and T-193 merged; V-1 answered for `pveum-json`; V-3 for T-195 |
| 3 | T-198, T-199; T-201 starts on what is merged; T164-1 and T162-6 | dev, qa, sec | T-197 merged; V-4, V-6 answered for T-199 |
| 4 | T-200, rest of T-201, final T-202 | docs, qa, sec | stories merged or descoped |

- QA may build the canary harness from wave 1 (SM); T-201 closes only after T-197 and T-198.
- Critical path (SM): T-192, T-196, T-197, T-199, T-201, T-202 (3+5+5+5+5+3 = 26 points).
- T164-1 is test code; it waits for wave 3 unless the PO allows it beside T-192.

## RA-07: external behaviour to verify before the dependent story is built

V-1 to V-5 are design section 11; V-6 and V-7 are added by the SM. None has been run.
Lab evidence so far is PVE 9.2, one node.

| ID | Behaviour | Blocks | Who can verify | Needs the user on the node? |
|----|-----------|--------|----------------|-----------------------------|
| V-1 | JSON from `pveum user token add --output-format json` (`value`, `full-tokenid`, `info.expire`, `info.privsep`) on PVE 8 and 9 | T-197 (`pveum-json`), T-199 | Security reads upstream source; then live | **Yes** (root). PVE 8 needs a PVE 8 node; none seen |
| V-2 | Token reading its own entry under `/access/users` | nothing (design does not use it) | no action | no |
| V-3 | Current Kiro and OpenCode config shapes; `claude mcp add` syntax | T-195 | dev or writer from each client's documentation | no; the user only to try a snippet in a client they use |
| V-4 | `ssh -T -o BatchMode=yes` to the node; root login policy in sshd; `restrict,command=` form | T-199, T-200 | user, from their workstation | **Yes** |
| V-5 | `termios` on macOS and WSL | nothing while Linux only | no action unless the PO adds platforms | no |
| V-6 (SM) | `/etc/pve/pve-root-ca.pem` verifies the certificate the API serves, for the name in `base_url` (a custom `pveproxy-ssl.pem` would break this) | T-199 bundle, T-200 | user on node; QA can confirm with the lab | **Yes** |
| V-7 (SM) | What PVE answers for an expired or regenerated token (the 401 hint assumes 401) | T-194 hint text | Security from source; QA live with a token the user creates | **Yes**, for the live check |

### Commands for the user (run as root on the lab node; nothing printed contains a secret)

```sh
# V-1: creates a throwaway token with no ACL, shows the shape with the value masked, removes it
pveum user token add mcp-lab@pve v1probe --privsep 1 --expire "$(date -d '+1 day' +%s)" \
  --output-format json | python3 -c \
  'import json,sys; d=json.load(sys.stdin); d["value"]="MASKED"; print(json.dumps(d))'
pveum user token remove mcp-lab@pve v1probe

# V-6
openssl verify -CAfile /etc/pve/pve-root-ca.pem /etc/pve/local/pve-ssl.pem
openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -ext subjectAltName
ls /etc/pve/local/pveproxy-ssl.pem 2>/dev/null   # present = custom certificate

# V-4, from the workstation (expect "no-tty")
ssh -T -o BatchMode=yes root@PVEHOST 'test -t 1 && echo tty || echo no-tty'
```

## Risks

- 46 points against one velocity data point of 44, which also carried unpointed work (SM:
  over-committed on review capacity). Carried items add to it.
- Four High stories need review before merge; Security is one stream with 3 points for eight
  stories (SM: light).
- V-1, V-4 and V-6 wait on the user. Ask in wave 0, not at wave 2.
- Descope (D-29): T-199, then T-198. Dropping T-199 also affects G-5, T-200 and the "no secret
  through a terminal" part of the goal for the lab flow; dropping T-198 leaves `token import`
  with `--base-url` as the only config writer (needs G-3).
- Usage-limit pauses (IMP-003): commit small and early (RA-13).

Open impediments carried in: IMP-003.

## Retro actions taken into this sprint

| Action | How it applies |
|--------|----------------|
| RA-07 | table above; no dependent build before its row is answered |
| RA-08 | done; the runtime budget is in the DoD (pty and fault-injection tests watched, SM) |
| RA-09 | T-194 fake-PVE withholds by privilege, including pools |
| RA-10 | G-6, G-4, carried items: one named owner; every SHOULD gets a row or written decline |
| RA-11 | T162-6 before the next live run; live check of `doctor --online` and the transfer by wave 3, not at sprint end |
| RA-12 | every report ends Done/Next/Blockers and reaches the SM each round |
| RA-13 | commit small and early |

## Open product questions

1. Is `init` needed for the lab if the bundle covers it (design 11)? Bears on descope.
2. Is a second token per tier acceptable for rotation? (design says yes; PO to confirm)
3. Linux only, or also macOS and WSL (V-5)?
4. Which MCP clients does the user actually run? Limits V-3 and T-195 effort.
5. Gaps G-3, G-4, G-5 (refinement): emitter, intent writer, bundle path under descope.
6. Is "not tested on PVE 8" acceptable for V-1 if no PVE 8 node is available?
7. Keep `--allow-nonstandard-secret` (design 4.2) in scope?
8. Who confirms T-200's acceptance criteria, and do the carried items get points?

## RA-07 answers (2026-12-13, run by the user on the lab node, PVE 9.2)

- **V-1 answered (PVE 9 only):** the JSON has `full-tokenid`, `value` and `info` with `expire` and
  `privsep`; both `info` values are **strings** (epoch seconds, `"1"`). T-197 parses them as such.
- **V-6 answered:** the node's root CA verifies the served certificate; its SAN covers the node's
  address and names. No custom `pveproxy-ssl.pem` was reported.
- **V-4 partly answered:** with `BatchMode=yes` root ssh from the workstation is refused
  (`publickey,password`), so no key is installed. Ruling (PO): the printed transfer command must
  work with a password prompt, so it does not set `BatchMode=yes`; a restricted key is documented
  as optional. **V-4 closed:** `ssh -T` over a password login reports `no-tty`, as the design expects.
