# Infrastructure audit (opt-in, read-only)

The repository scan shows what the code and the IaC *intend*. The collectors and the probes show what is *deployed*
and what the endpoints *actually negotiate*. Both go into the same score calculation.

**Ground rules. The agent must follow these rules.**
1. **Ask first.** Run `infra` and `probe` only after the user confirms each scope. A scope is a cloud account or
   subscription, a kube context, or a set of hosts. Name the commands that the tool will run (see the tables below),
   or show the `--dry-run` output.
2. Keep the audit read-only. Collectors call only **list**, **describe**, **get** and **show** commands. They never
   create, modify or delete anything. They use the CLI credentials that the user already has.
3. Do not read a private key. The collectors never read one. They get a Kubernetes TLS secret with a jsonpath that
   returns only `tls.crt`. Key Vault calls and KMS calls return only public metadata.
4. Probe only the hosts that the user listed, or the hosts in the user's own IaC (`--from-iac`) or infrastructure
   inventory (`--from-infra`). A probe contacts no other host. Always show the target list first with
   `pqc.py probe … --dry-run`.
5. Each collector lists each command that it ran in its `infra-<name>.json` (`commands`). It lists errors under
   `errors`, for example missing permissions or disabled APIs. The *Scan coverage* section of the engineering report
   shows the same errors. If a resource is behind an error, the audit did **not assess** it. Say so.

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

`--record DIR` saves the raw command output as JSON. You can then review the output offline. You can also collect it
on a jump host and analyze it in a different place. `--replay DIR` answers from that data and runs no commands.
`probe` takes the same flags.

A recording keeps its date (`recorded_on`). A replay uses that date for the `generated` field of the output and for
the certificate-expiry checks. Thus a replay judges each certificate as it was on the date of the recording. The
tests and the fictional cloud examples in the repository use replay.

## Collectors

### `--local` (this host)
| Checks | How |
|---|---|
| Cryptography runtimes against the post-quantum minimums: OpenSSL, OpenSSH, Go, Java, Node.js, Python `ssl`, .NET | `openssl version`, `ssh -V`, `go version`, `java -version`, `node --version`, `python3 -c …`, `dotnet --version` |
| OpenSSL config (Groups, MinProtocol) | read `OPENSSLDIR/openssl.cnf` (from `openssl version -d`) |
| SSH client defaults | `ssh -G -F /dev/null pqc-audit.invalid`. This command prints the compiled-in defaults, makes no connection and ignores the user configuration, so `Match exec` never runs. |
| SSH configs | read `/etc/ssh/ssh_config(.d)`, `~/.ssh/config`, `/etc/ssh/sshd_config(.d)` |
| SSH host and user **public** keys | `/etc/ssh/ssh_host_*_key.pub`, `~/.ssh/*.pub`, `~/.ssh/authorized_keys` |
| Trust store PQ roots | macOS `security find-certificate -a -p <SystemRoots>`, the Linux CA bundle, OpenSSL `cert.pem` |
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

The collector needs RBAC permission for `get` and `list` on secrets (type tls), ingresses, services, configmaps,
gateways and cert-manager certificates. The built-in `view` ClusterRole **excludes secrets**. Grant a narrow role for
TLS secrets, or accept that the collector skips them (the output shows this as an error).

### `--aws` (aws CLI; `--aws-profile`, `--regions`)
| Checks | Command |
|---|---|
| Account | `sts get-caller-identity` |
| ALB/NLB TLS listener policies: legacy, classical, PQ hybrid, CNSA2 | `elbv2 describe-load-balancers`, `elbv2 describe-listeners` |
| CloudFront viewer minimum protocol | `cloudfront list-distributions` |
| API Gateway custom-domain security policy (v1 and v2) | `apigateway get-domain-names`, `apigatewayv2 get-domain-names` |
| ACM certificate key algorithms | `acm list-certificates --includes keyTypes=…`. Without this filter, ACM lists RSA-2048 only. |
| Private CA key and signing algorithms (ML-DSA aware) | `acm-pca list-certificate-authorities` |
| KMS asymmetric key specs (RSA/ECC/ML-DSA/ML-KEM) | `kms list-keys`, `kms describe-key` (first 500 per region) |
| RDS server CA | `rds describe-db-instances` |
| EC2 SSH key pairs | `ec2 describe-key-pairs` |

For IAM, the AWS managed policy `SecurityAudit` or `ReadOnlyAccess` covers each call.

### `--gcp` (gcloud; `--gcp-project`)
| Checks | Command |
|---|---|
| SSL policies, including the implicit **COMPATIBLE / TLS 1.0** default when a proxy has none | `compute ssl-policies list`, `compute target-https-proxies list`, `compute target-ssl-proxies list` |
| Exposure of each proxy | `compute forwarding-rules list` |
| SSL certificates (public PEM) | `compute ssl-certificates list` |
| Cloud KMS algorithms | `asset search-all-resources` → `kms keys describe`, or `kms locations/keyrings/keys list` |
| Cloud SQL server CA | `sql instances list` |

GCP SSL policies **do not expose key-exchange groups**. Each proxy gets an `unknown` finding that asks for a probe.
To close the finding, run `probe --from-infra`. The collector needs the role `roles/viewer`. Add
`roles/cloudasset.viewer` for fast KMS discovery.

### `--azure` (az; `--subscription`)
| Checks | Command |
|---|---|
| Application Gateway SSL policy (predefined, custom or missing) | `network application-gateway list` |
| Front Door custom-domain TLS (min version, PQ policy) | `afd profile list`, `afd custom-domain list` |
| Key Vault key types and sizes, certificate algorithms (public `cer`) | `keyvault list`, `keyvault key list/show`, `keyvault certificate list/show` |
| Storage account and Azure SQL minimum TLS | `storage account list`, `sql server list` |

The collector needs the Reader role and Key Vault data-plane read access (*Key Vault Reader* for metadata,
*Crypto/Certificate User* for key details).

## Probes (`probe`)

### TLS (`openssl s_client`, OpenSSL ≥ 3.5; override with `PQC_OPENSSL=/path/to/openssl`)
The probe makes about 9 short handshakes with each endpoint. It sends no application data. The handshakes are:
1. `-showcerts -groups <all PQ + classical>` gets the preferred group of the server, its signature type and its
   chain.
2. The probe makes one handshake for each group, **offered alone**: `SecP384r1MLKEM1024`, `MLKEM1024`,
   `X25519MLKEM768`, `SecP256r1MLKEM768`, then the classical groups. A success proves that the server accepts that
   group.
3. `-tls1_2`, `-tls1_1` and `-tls1` (at `@SECLEVEL=0`) find the legacy versions that the server still accepts.

The probe supports these target formats:
- `host`, `host:port`, `[v6]:port`
- `https://…`
- `smtp://`, `imap://`, `pop3://`, `ftp://`, `postgres://`, `mysql://`, `ldap://`, `xmpp://`. These schemes use
  STARTTLS. Ports 25, 587, 143, 110, 21, 5432, 3306, 389 and 5222 also use STARTTLS.

The probe gives these findings:
- `PROBE-TLS-KEX` reports CNSA 2.0, hybrid-not-CNSA, or classical only.
- `PROBE-TLS-PROTOCOL-LEGACY`, `-NO-TLS13` and `-TLS12`.
- `PROBE-TLS-CERT` for the leaf certificate and `PROBE-TLS-CA` for the issuing certificate.

### SSH (`ssh -vv`)
- The probe connects as user `pqc-audit-probe` with **every authentication method disabled** and with
  `-F /dev/null`. It never reads your keys or your SSH agent (`IdentityFile=/dev/null`, `IdentityAgent=none`). It
  never writes `known_hosts` (`UserKnownHostsFile=/dev/null`).
- It reads the KEXINIT of the server (the key-exchange and host-key algorithm lists) and the server version.
- It then disconnects. It runs no command and sends no credentials.
- Warn the owner of a monitored host before the probe. The server logs a pre-auth "invalid user pqc-audit-probe"
  line.
- The findings are `PROBE-SSH-KEX` and `PROBE-SSH-HOSTKEY`. `PROBE-SSH-KEX` flags SHA-1, group1 and group14-sha1,
  and it reports the ML-KEM hybrid status. `PROBE-SSH-HOSTKEY` flags `ssh-rsa` (SHA-1) and `ssh-dss`.

## Reading the results with the code scan
- **The IaC says post-quantum, but the probe says classical.** The cause is deployment drift, an old load balancer
  policy, or a CDN or a WAF in front of the endpoint. Check the edge first.
- **The public hostname negotiates ML-KEM, but it is behind a CDN.** The probe saw the CDN edge, where hybrid
  ML-KEM is usually on by default. The connection from the edge to the origin usually does not have it. If the user
  approves, probe the origin directly (its own hostname or address). Plan the fix at the origin.
- **The probe accepts X25519MLKEM768 but not SecP384r1MLKEM1024.** This result is NIST-safe, but it is a gap under
  `cnsa2`. For NSS, change to a CNSA2 policy (AWS `…CNSA2…`) or set the groups to `SecP384r1MLKEM1024:MLKEM1024`.
- **The server still accepts classical groups with the post-quantum groups.** This is normal in the transition,
  because clients without post-quantum support still connect. For NSS endpoints with controlled clients, plan to
  remove the classical groups (NSA action 5).
- **`unknown` from GCP, Front Door or ingress-nginx defaults.** Run the probe. The probe result replaces the
  `unknown` result.
- **One problem, several sources.** Collectors record the endpoints that each resource serves (`extra.endpoints`)
  and the certificate fingerprints that they read. The IaC, a collector and the probe can report the same endpoint,
  certificate or Kubernetes TLS secret with the same problem. The score step then makes one issue from them, in the
  source where you make the fix (see `risk-model.md`). Different problems on one endpoint stay separate issues
  (legacy versions, no TLS 1.3, classical groups). In each note, say which change closes the issue.
