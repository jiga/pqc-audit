# Infrastructure audit (opt-in, read-only)

The repository scan shows what the code and IaC *intend*. The collectors and probes show what is *deployed* and
what endpoints *actually negotiate*. Both feed the same scoring.

**Ground rules. The agent must follow these.**
1. **Ask first.** Run `infra` and `probe` only after the user confirms each scope: which cloud account or
   subscription, which kube context, which hosts. Name the commands that will run (list below), or show
   `--dry-run` output.
2. Collectors use the CLI credentials the user already has. They only call **list / describe / get / show**, and they
   never create, modify or delete anything.
3. Private keys are never read. Kubernetes TLS secrets are fetched with a jsonpath that returns only `tls.crt`.
   Key Vault and KMS calls return public metadata only.
4. Probes contact only hosts the user listed, or hosts found in their own IaC (`--from-iac`) or infra inventory
   (`--from-infra`). Always show the target list first: `pqc.py probe … --dry-run`.
5. Every command a collector ran is listed in its `infra-<name>.json` (`commands`). Errors such as missing
   permissions or disabled APIs are listed under `errors` and in the engineering report's *Scan coverage* section.
   Resources behind an error were **not assessed**. Say so.

```bash
python3 scripts/pqc.py infra   <repo> --local                         # this machine
python3 scripts/pqc.py infra   <repo> --k8s --kube-context prod --namespace shop
python3 scripts/pqc.py infra   <repo> --aws --aws-profile audit --regions us-east-1,us-west-2
python3 scripts/pqc.py infra   <repo> --gcp --gcp-project my-proj
python3 scripts/pqc.py infra   <repo> --azure --subscription <id>
python3 scripts/pqc.py probe   <repo> --from-infra --from-iac --dry-run     # review targets
python3 scripts/pqc.py probe   <repo> --targets api.example.com,10.0.0.5:8443 --ssh bastion.example.com
python3 scripts/pqc.py score   <repo>   # picks up infra-*.json and probe.json from the output dir
```

`--record DIR` saves raw command output as JSON so it can be reviewed offline or collected on a jump host and
analysed elsewhere. `--replay DIR` answers from that data instead of running anything. `probe` takes the same flags.
A recording keeps its date (`recorded_on`), and a replay uses that date for the output's `generated` field and for
certificate-expiry checks, so it judges certificates as they stood when they were recorded. Tests and the fictional
cloud examples in the repository use replay.

## Collectors

### `--local` (this host)
| Checks | How |
|---|---|
| Crypto runtimes vs PQ minimums: OpenSSL, OpenSSH, Go, Java, Node.js, Python `ssl`, .NET | `openssl version`, `ssh -V`, `go version`, `java -version`, `node --version`, `python3 -c …`, `dotnet --version` |
| OpenSSL config (Groups, MinProtocol) | read `OPENSSLDIR/openssl.cnf` (from `openssl version -d`) |
| SSH client defaults | `ssh -G -F /dev/null pqc-audit.invalid`. This prints compiled-in defaults, makes no connection and ignores user config, so `Match exec` is never run. |
| SSH configs | read `/etc/ssh/ssh_config(.d)`, `~/.ssh/config`, `/etc/ssh/sshd_config(.d)` |
| SSH host and user **public** keys | `/etc/ssh/ssh_host_*_key.pub`, `~/.ssh/*.pub`, `~/.ssh/authorized_keys` |
| Trust store PQ roots | macOS `security find-certificate -a -p <SystemRoots>`; Linux CA bundle; OpenSSL `cert.pem` |
| `java.security` | `java -XshowSettings:properties -version` → `$JAVA_HOME/conf/security/java.security` |

### `--k8s` (kubectl, current or `--kube-context`)
| Checks | Command |
|---|---|
| TLS secrets: certificate chain only | `kubectl get secrets -A --field-selector type=kubernetes.io/tls -o jsonpath=…tls.crt…` |
| Ingress TLS hosts, ssl-protocols annotation | `kubectl get ingresses -A -o json` |
| Gateway API HTTPS/TLS listeners | `kubectl get gateways.gateway.networking.k8s.io -A -o json` |
| LoadBalancer services (probe targets) | `kubectl get services -A -o json` |
| ingress-nginx `ssl-protocols` / `ssl-ecdh-curve` | `kubectl get configmaps -A -l app.kubernetes.io/name=ingress-nginx -o json` |
| cert-manager key algorithm and size (unset means RSA-2048) | `kubectl get certificates.cert-manager.io -A -o json` |
| Istio `ecdhCurves`, `minProtocolVersion` | `kubectl get configmap istio -n istio-system -o json` |
| API server endpoint (probe target) | `kubectl config view --minify -o jsonpath=…server` |

RBAC needed: `get`/`list` on secrets (type tls), ingresses, services, configmaps, gateways and cert-manager
certificates. The built-in `view` ClusterRole **excludes secrets**. Grant a narrow role for TLS secrets or accept that
they're skipped (this shows as an error).

### `--aws` (aws CLI; `--aws-profile`, `--regions`)
| Checks | Command |
|---|---|
| Account | `sts get-caller-identity` |
| ALB/NLB TLS listener policies: legacy, classical, PQ hybrid, CNSA2 | `elbv2 describe-load-balancers`, `elbv2 describe-listeners` |
| CloudFront viewer minimum protocol | `cloudfront list-distributions` |
| API Gateway custom-domain security policy (v1 and v2) | `apigateway get-domain-names`, `apigatewayv2 get-domain-names` |
| ACM certificate key algorithms | `acm list-certificates --includes keyTypes=…`. Without this filter ACM lists RSA-2048 only. |
| Private CA key and signing algorithms (ML-DSA aware) | `acm-pca list-certificate-authorities` |
| KMS asymmetric key specs (RSA/ECC/ML-DSA/ML-KEM) | `kms list-keys`, `kms describe-key` (first 500 per region) |
| RDS server CA | `rds describe-db-instances` |
| EC2 SSH key pairs | `ec2 describe-key-pairs` |

IAM: the AWS managed `SecurityAudit` or `ReadOnlyAccess` policy covers every call.

### `--gcp` (gcloud; `--gcp-project`)
| Checks | Command |
|---|---|
| SSL policies, including the implicit **COMPATIBLE / TLS 1.0** default when a proxy has none | `compute ssl-policies list`, `compute target-https-proxies list`, `compute target-ssl-proxies list` |
| Exposure of each proxy | `compute forwarding-rules list` |
| SSL certificates (public PEM) | `compute ssl-certificates list` |
| Cloud KMS algorithms | `asset search-all-resources` → `kms keys describe`, or `kms locations/keyrings/keys list` |
| Cloud SQL server CA | `sql instances list` |

GCP SSL policies **don't expose key-exchange groups**. Each proxy gets an `unknown` "probe me" finding. Close it with
`probe --from-infra`. Roles: `roles/viewer`, plus `roles/cloudasset.viewer` for fast KMS discovery.

### `--azure` (az; `--subscription`)
| Checks | Command |
|---|---|
| Application Gateway SSL policy (predefined, custom or missing) | `network application-gateway list` |
| Front Door custom-domain TLS (min version, PQ policy) | `afd profile list`, `afd custom-domain list` |
| Key Vault key types and sizes, certificate algorithms (public `cer`) | `keyvault list`, `keyvault key list/show`, `keyvault certificate list/show` |
| Storage account and Azure SQL minimum TLS | `storage account list`, `sql server list` |

Roles: Reader, plus Key Vault data-plane read (*Key Vault Reader* for metadata, *Crypto/Certificate User* for key
details).

## Probes (`probe`)

### TLS (`openssl s_client`, OpenSSL ≥ 3.5; override with `PQC_OPENSSL=/path/to/openssl`)
Each endpoint takes about 9 short handshakes, and no application data is sent:
1. `-showcerts -groups <all PQ + classical>` gets the server's preferred group, its signature type and its chain.
2. One handshake per group **offered alone**: `SecP384r1MLKEM1024`, `MLKEM1024`, `X25519MLKEM768`,
   `SecP256r1MLKEM768`, then classical. A success proves the server accepts that group.
3. `-tls1_2`, `-tls1_1`, `-tls1` (at `@SECLEVEL=0`) find which legacy versions are still accepted.

Supported target formats:
- `host`, `host:port`, `[v6]:port`
- `https://…`
- `smtp://`, `imap://`, `pop3://`, `ftp://`, `postgres://`, `mysql://`, `ldap://`, `xmpp://`. These use STARTTLS, and so
  do ports 25, 587, 143, 110, 21, 5432, 3306, 389 and 5222.

Findings:
- `PROBE-TLS-KEX`: CNSA 2.0, hybrid-not-CNSA, or classical only.
- `PROBE-TLS-PROTOCOL-LEGACY`, `-NO-TLS13` and `-TLS12`.
- `PROBE-TLS-CERT` / `PROBE-TLS-CA` for the leaf and the issuing certificate.

### SSH (`ssh -vv`)
- The probe connects as user `pqc-audit-probe` with **every authentication method disabled** and `-F /dev/null`.
  It never reads your keys or SSH agent (`IdentityFile=/dev/null`, `IdentityAgent=none`) and never writes
  `known_hosts` (`UserKnownHostsFile=/dev/null`).
- It reads the server's KEXINIT: the key-exchange and host-key algorithm lists, and the server version.
- It then disconnects. Nothing is executed and no credentials are sent.
- The server logs a pre-auth "invalid user pqc-audit-probe" line. Warn the owner of monitored hosts first.
- Findings: `PROBE-SSH-KEX`, which flags SHA-1/group1/group14-sha1 and reports ML-KEM hybrid status, and
  `PROBE-SSH-HOSTKEY`, which flags `ssh-rsa` (SHA-1) and `ssh-dss`.

## Reading the results with the code scan
- **IaC says PQ, but the probe says classical.** Deployment drift, an old load balancer policy, or a CDN or WAF in
  front. Check the edge first.
- **The public hostname negotiates ML-KEM, but it sits behind a CDN.** The probe saw the CDN edge, where hybrid
  ML-KEM is usually on by default. The edge-to-origin leg usually is not. Probe the origin directly (its own hostname
  or address, with the user's go-ahead), and plan the fix there.
- **The probe accepts X25519MLKEM768 but not SecP384r1MLKEM1024.** NIST-safe, a gap under `cnsa2`. For NSS, switch to a
  CNSA2 policy (AWS `…CNSA2…`) or set the groups to `SecP384r1MLKEM1024:MLKEM1024`.
- **Classical groups still accepted alongside PQ.** Normal during transition, since non-PQ clients still connect.
  For NSS endpoints with controlled clients, plan to remove them (NSA action 5).
- **`unknown` from GCP, Front Door or ingress-nginx defaults.** Run the probe. Its result supersedes the unknown.
- **One problem, several sources.** Collectors record the endpoints each resource serves (`extra.endpoints`) and the
  certificate fingerprints they read. When the IaC, a collector and the probe report the same endpoint, certificate or
  Kubernetes TLS secret with the same problem, scoring makes them one issue in the source where the fix is made (see
  `risk-model.md`). Different problems on one endpoint (legacy versions, no TLS 1.3, classical groups) stay separate
  issues: say in each note which change closes it.
