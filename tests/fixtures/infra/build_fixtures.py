#!/usr/bin/env python3
"""Regenerate the recorded CLI responses used to test the cloud / Kubernetes collectors offline.

    python3 tests/fixtures/infra/build_fixtures.py      (needs OpenSSL >= 3.5 for the ML-DSA-87 certificate)

Each output file has the Runner replay format: {"commands": [{"argv": [...], "rc": 0, "stdout"|"stdout_json": ...}]}.
The data is synthetic (account 111122223333, example hosts) and shaped like real CLI output.
"""
import base64
import json
import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def make_certs():
    d = tempfile.mkdtemp(prefix="pqc-fixtures-")
    subj = lambda cn: ["-subj", f"/CN={cn}"]  # noqa: E731
    openssl("req", "-x509", "-newkey", "rsa:4096", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "3650",
            *subj("Example Root CA"), cwd=d)
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", *subj("shop.example.net"),
            cwd=d)
    with open(os.path.join(d, "ext.cnf"), "w") as fh:
        fh.write("basicConstraints=CA:FALSE\nsubjectAltName=DNS:shop.example.net\n")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out",
            "leaf.crt", "-days", "365", "-extfile", "ext.cnf", cwd=d)
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "ec.key",
            "-out", "ec.crt", "-days", "365", *subj("www.example.net"), cwd=d)
    openssl("req", "-x509", "-newkey", "mldsa87", "-nodes", "-keyout", "pq.key", "-out", "pq.crt", "-days", "365",
            *subj("secure.example.net"), cwd=d)
    openssl("x509", "-in", "ca.crt", "-outform", "DER", "-out", "ca.der", cwd=d)
    read = lambda n: open(os.path.join(d, n)).read()  # noqa: E731
    return {"leaf_chain": read("leaf.crt") + read("ca.crt"), "ec": read("ec.crt") + read("ca.crt"), "pq": read("pq.crt"),
            "ca": read("ca.crt"), "ca_der_b64": base64.b64encode(open(os.path.join(d, "ca.der"), "rb").read()).decode()}


def cmd(argv, out=None, rc=0, stderr=""):
    e = {"argv": argv, "rc": rc, "stderr": stderr}
    if isinstance(out, (dict, list)):
        e["stdout_json"] = out
    else:
        e["stdout"] = out or ""
    return e


def aws():
    R = ["--region", "us-east-1", "--output", "json"]
    G = ["--output", "json"]
    lb1 = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/shop-public/1a2b"
    lb2 = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/payments-internal/3c4d"
    lb3 = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/net/nss-gateway/5e6f"
    keys = {"k-rsa": ("RSA_2048", "SIGN_VERIFY"), "k-ec": ("ECC_NIST_P256", "SIGN_VERIFY"),
            "k-mldsa": ("ML_DSA_87", "SIGN_VERIFY"), "k-sym": ("SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"),
            "k-rsadec": ("RSA_3072", "ENCRYPT_DECRYPT")}
    c = [
        cmd(["aws", "sts", "get-caller-identity"] + G, {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:user/auditor"}),
        cmd(["aws", "configure", "get", "region"], "us-east-1\n"),
        cmd(["aws", "cloudfront", "list-distributions"] + G, {"DistributionList": {"Items": [
            {"Id": "E1EXAMPLE", "DomainName": "d111.cloudfront.net", "Aliases": {"Items": ["cdn.example.net"]},
             "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1_2016", "SSLSupportMethod": "sni-only"}},
            {"Id": "E2EXAMPLE", "DomainName": "d222.cloudfront.net",
             "ViewerCertificate": {"CloudFrontDefaultCertificate": True}}]}}),
        cmd(["aws", "elbv2", "describe-load-balancers"] + R, {"LoadBalancers": [
            {"LoadBalancerArn": lb1, "LoadBalancerName": "shop-public", "Scheme": "internet-facing",
             "DNSName": "shop-public-123.us-east-1.elb.amazonaws.com"},
            {"LoadBalancerArn": lb2, "LoadBalancerName": "payments-internal", "Scheme": "internal",
             "DNSName": "internal-payments-456.us-east-1.elb.amazonaws.com"},
            {"LoadBalancerArn": lb3, "LoadBalancerName": "nss-gateway", "Scheme": "internet-facing",
             "DNSName": "nss-gateway-789.elb.us-east-1.amazonaws.com"}]}),
        cmd(["aws", "elbv2", "describe-listeners", "--load-balancer-arn", lb1] + R, {"Listeners": [
            {"ListenerArn": lb1 + "/l1", "Port": 443, "Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-2016-08"},
            {"ListenerArn": lb1 + "/l0", "Port": 80, "Protocol": "HTTP"}]}),
        cmd(["aws", "elbv2", "describe-listeners", "--load-balancer-arn", lb2] + R, {"Listeners": [
            {"ListenerArn": lb2 + "/l1", "Port": 443, "Protocol": "HTTPS",
             "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"}]}),
        cmd(["aws", "elbv2", "describe-listeners", "--load-balancer-arn", lb3] + R, {"Listeners": [
            {"ListenerArn": lb3 + "/l1", "Port": 443, "Protocol": "TLS",
             "SslPolicy": "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07"}]}),
        cmd(["aws", "apigateway", "get-domain-names"] + R, {"items": [
            {"domainName": "api.example.net", "securityPolicy": "TLS_1_0", "endpointConfiguration": {"types": ["REGIONAL"]}}]}),
        cmd(["aws", "apigatewayv2", "get-domain-names"] + R, {"Items": [
            {"DomainName": "ws.example.net", "DomainNameConfigurations": [{"SecurityPolicy": "TLS_1_2"}]}]}),
        cmd(["aws", "acm", "list-certificates", "--includes",
             "keyTypes=RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1"] + R,
            {"CertificateSummaryList": [
                {"CertificateArn": "arn:aws:acm:us-east-1:111122223333:certificate/aaaa1111-2222", "DomainName": "shop.example.net",
                 "KeyAlgorithm": "RSA-2048", "Type": "AMAZON_ISSUED", "InUse": True, "NotAfter": "2027-03-01T00:00:00Z"},
                {"CertificateArn": "arn:aws:acm:us-east-1:111122223333:certificate/bbbb3333-4444", "DomainName": "pay.example.net",
                 "KeyAlgorithm": "EC-prime256v1", "Type": "IMPORTED", "InUse": True, "NotAfter": "2027-01-15T00:00:00Z"}]}),
        cmd(["aws", "acm-pca", "list-certificate-authorities"] + R, {"CertificateAuthorities": [
            {"Arn": "arn:aws:acm-pca:us-east-1:111122223333:certificate-authority/ca-1", "Type": "ROOT", "Status": "ACTIVE",
             "CertificateAuthorityConfiguration": {"KeyAlgorithm": "EC_prime256v1", "SigningAlgorithm": "SHA256WITHECDSA",
                                                   "Subject": {"CommonName": "Example Internal Root"}}},
            {"Arn": "arn:aws:acm-pca:us-east-1:111122223333:certificate-authority/ca-2", "Type": "ROOT", "Status": "ACTIVE",
             "CertificateAuthorityConfiguration": {"KeyAlgorithm": "ML_DSA_87", "SigningAlgorithm": "ML_DSA_87",
                                                   "Subject": {"CommonName": "Example PQ Root"}}}]}),
        cmd(["aws", "kms", "list-keys"] + R, {"Keys": [{"KeyId": k} for k in keys]}),
    ]
    for k, (spec, usage) in keys.items():
        c.append(cmd(["aws", "kms", "describe-key", "--key-id", k] + R, {"KeyMetadata": {
            "KeyId": k, "KeySpec": spec, "KeyUsage": usage, "KeyManager": "CUSTOMER", "KeyState": "Enabled"}}))
    c += [
        cmd(["aws", "rds", "describe-db-instances"] + R, {"DBInstances": [
            {"DBInstanceIdentifier": "orders-db", "CACertificateIdentifier": "rds-ca-rsa2048-g1", "PubliclyAccessible": True,
             "Endpoint": {"Address": "orders-db.abc.us-east-1.rds.amazonaws.com", "Port": 5432}},
            {"DBInstanceIdentifier": "ledger-db", "CACertificateIdentifier": "rds-ca-ecc384-g1", "PubliclyAccessible": False,
             "Endpoint": {"Address": "ledger-db.abc.us-east-1.rds.amazonaws.com", "Port": 5432}}]}),
        cmd(["aws", "ec2", "describe-key-pairs"] + R, {"KeyPairs": [
            {"KeyName": "ops-legacy", "KeyType": "rsa"}, {"KeyName": "ops-2025", "KeyType": "ed25519"}]}),
    ]
    return c


def gcp(certs):
    P = ["--project", "demo-proj", "--format", "json"]
    return [
        cmd(["gcloud", "config", "get-value", "project"], "demo-proj\n"),
        cmd(["gcloud", "compute", "ssl-policies", "list"] + P, [
            {"name": "modern-12", "profile": "MODERN", "minTlsVersion": "TLS_1_2"},
            {"name": "legacy", "profile": "COMPATIBLE", "minTlsVersion": "TLS_1_0"}]),
        cmd(["gcloud", "compute", "ssl-certificates", "list"] + P, [
            {"name": "www-cert", "type": "SELF_MANAGED", "certificate": certs["ec"],
             "subjectAlternativeNames": ["www.example.net"]},
            {"name": "managed-cert", "type": "MANAGED", "managed": {"domains": ["app.example.net"]}}]),
        cmd(["gcloud", "compute", "forwarding-rules", "list"] + P, [
            {"name": "www-fr", "IPAddress": "203.0.113.10", "portRange": "443-443", "loadBalancingScheme": "EXTERNAL_MANAGED",
             "target": "https://www.googleapis.com/compute/v1/projects/demo-proj/global/targetHttpsProxies/www-proxy"}]),
        cmd(["gcloud", "compute", "target-https-proxies", "list"] + P, [
            {"name": "www-proxy", "sslPolicy": "https://www.googleapis.com/compute/v1/projects/demo-proj/global/sslPolicies/modern-12",
             "sslCertificates": ["https://www.googleapis.com/compute/v1/projects/demo-proj/global/sslCertificates/www-cert"]},
            {"name": "app-proxy",
             "sslCertificates": ["https://www.googleapis.com/compute/v1/projects/demo-proj/global/sslCertificates/managed-cert"]}]),
        cmd(["gcloud", "compute", "target-ssl-proxies", "list"] + P, []),
        cmd(["gcloud", "asset", "search-all-resources", "--scope", "projects/demo-proj", "--asset-types",
             "cloudkms.googleapis.com/CryptoKey"] + P, rc=1, stderr="Cloud Asset API has not been used in project demo-proj"),
        cmd(["gcloud", "kms", "locations", "list"] + P, [{"locationId": "global"}, {"locationId": "us-east1"}]),
        cmd(["gcloud", "kms", "keyrings", "list", "--location", "global"] + P,
            [{"name": "projects/demo-proj/locations/global/keyRings/app"}]),
        cmd(["gcloud", "kms", "keyrings", "list", "--location", "us-east1"] + P, []),
        cmd(["gcloud", "kms", "keys", "list", "--keyring", "app", "--location", "global"] + P, [
            {"name": "projects/demo-proj/locations/global/keyRings/app/cryptoKeys/signer", "purpose": "ASYMMETRIC_SIGN",
             "versionTemplate": {"algorithm": "EC_SIGN_P256_SHA256", "protectionLevel": "HSM"}},
            {"name": "projects/demo-proj/locations/global/keyRings/app/cryptoKeys/pq-signer", "purpose": "ASYMMETRIC_SIGN",
             "versionTemplate": {"algorithm": "PQ_SIGN_ML_DSA_87", "protectionLevel": "SOFTWARE"}},
            {"name": "projects/demo-proj/locations/global/keyRings/app/cryptoKeys/wrap", "purpose": "ASYMMETRIC_DECRYPT",
             "versionTemplate": {"algorithm": "RSA_DECRYPT_OAEP_3072_SHA256", "protectionLevel": "HSM"}},
            {"name": "projects/demo-proj/locations/global/keyRings/app/cryptoKeys/data", "purpose": "ENCRYPT_DECRYPT",
             "versionTemplate": {"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION", "protectionLevel": "SOFTWARE"}}]),
        cmd(["gcloud", "sql", "instances", "list"] + P, [
            {"name": "orders-sql", "settings": {"ipConfiguration": {"ipv4Enabled": True, "authorizedNetworks": [{"value": "0.0.0.0/0"}]}},
             "serverCaCert": {"cert": certs["ca"]}}]),
    ]


def azure(certs):
    O = ["--output", "json"]
    n256 = base64.urlsafe_b64encode(b"\xc3" * 256).decode().rstrip("=")
    kv = "https://ops-kv.vault.azure.net"
    return [
        cmd(["az", "account", "show"] + O, {"id": "00000000-1111-2222-3333-444444444444", "name": "prod"}),
        cmd(["az", "network", "application-gateway", "list"] + O, [
            {"name": "agw-shop", "resourceGroup": "rg-web", "sslPolicy": {"policyType": "Predefined", "policyName": "AppGwSslPolicy20150501"},
             "frontendIPConfigurations": [{"publicIPAddress": {"id": "/pip"}}],
             "httpListeners": [{"protocol": "Https", "hostName": "shop.example.org"}]},
            {"name": "agw-int", "resourceGroup": "rg-int", "sslPolicy": {"policyType": "Predefined", "policyName": "AppGwSslPolicy20220101"},
             "frontendIPConfigurations": [{"privateIPAddress": "10.0.0.5"}], "httpListeners": []}]),
        cmd(["az", "afd", "profile", "list"] + O, [{"name": "fd-main", "resourceGroup": "rg-edge"}]),
        cmd(["az", "afd", "custom-domain", "list", "--profile-name", "fd-main", "--resource-group", "rg-edge"] + O, [
            {"hostName": "www.example.org", "tlsSettings": {"minimumTlsVersion": "TLS12", "certificateType": "ManagedCertificate"}}]),
        cmd(["az", "keyvault", "list"] + O, [{"name": "ops-kv", "resourceGroup": "rg-sec"}]),
        cmd(["az", "keyvault", "key", "list", "--vault-name", "ops-kv"] + O, [
            {"kid": f"{kv}/keys/signing", "name": "signing"}, {"kid": f"{kv}/keys/ec-signing", "name": "ec-signing"}]),
        cmd(["az", "keyvault", "key", "show", "--id", f"{kv}/keys/signing"] + O,
            {"key": {"kty": "RSA-HSM", "n": n256, "e": "AQAB"}}),
        cmd(["az", "keyvault", "key", "show", "--id", f"{kv}/keys/ec-signing"] + O,
            {"key": {"kty": "EC", "crv": "P-384"}}),
        cmd(["az", "keyvault", "certificate", "list", "--vault-name", "ops-kv"] + O, [{"id": f"{kv}/certificates/root", "name": "root"}]),
        cmd(["az", "keyvault", "certificate", "show", "--id", f"{kv}/certificates/root"] + O,
            {"cer": certs["ca_der_b64"], "policy": {"keyProperties": {"keyType": "RSA", "keySize": 4096}}}),
        cmd(["az", "storage", "account", "list"] + O, [
            {"name": "legacystore", "resourceGroup": "rg-data", "minimumTlsVersion": "TLS1_0"},
            {"name": "newstore", "resourceGroup": "rg-data", "minimumTlsVersion": "TLS1_2"}]),
        cmd(["az", "sql", "server", "list"] + O, [
            {"name": "sql-orders", "resourceGroup": "rg-data", "minimalTlsVersion": "None",
             "fullyQualifiedDomainName": "sql-orders.database.windows.net"}]),
    ]


def k8s(certs):
    B = ["kubectl", "--context", "prod-cluster"]
    b64 = lambda s: base64.b64encode(s.encode()).decode()  # noqa: E731
    secrets = (f"shop\tshop-tls\t{b64(certs['leaf_chain'])}\n"
               f"secure\tpq-tls\t{b64(certs['pq'])}\n"
               "kube-system\tempty-tls\t\n")
    ing = {"items": [{"metadata": {"namespace": "shop", "name": "storefront",
                                   "annotations": {"nginx.ingress.kubernetes.io/ssl-protocols": "TLSv1.1 TLSv1.2"}},
                      "spec": {"ingressClassName": "nginx",
                               "tls": [{"hosts": ["shop.example.net"], "secretName": "shop-tls"}]}}]}
    return [
        cmd(["kubectl", "config", "current-context"], "prod-cluster\n"),
        cmd(B + ["config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}"],
            "https://k8s-api.example.net:6443"),
        cmd(B + ["get", "secrets", "-A", "--field-selector", "type=kubernetes.io/tls", "-o",
                 'jsonpath={range .items[*]}{.metadata.namespace}{"\\t"}{.metadata.name}{"\\t"}{.data.tls\\.crt}{"\\n"}{end}'],
            secrets),
        cmd(B + ["get", "ingresses", "-A", "-o", "json"], ing),
        cmd(B + ["get", "gateways.gateway.networking.k8s.io", "-A", "-o", "json"], rc=1,
            stderr='error: the server doesn\'t have a resource type "gateways"'),
        cmd(B + ["get", "services", "-A", "-o", "json"], {"items": [
            {"metadata": {"namespace": "ingress-nginx", "name": "ingress-nginx-controller"},
             "spec": {"type": "LoadBalancer", "ports": [{"name": "https", "port": 443}]},
             "status": {"loadBalancer": {"ingress": [{"hostname": "a1b2.elb.us-east-1.amazonaws.com"}]}}}]}),
        cmd(B + ["get", "configmaps", "-A", "-l", "app.kubernetes.io/name=ingress-nginx", "-o", "json"], {"items": [
            {"metadata": {"namespace": "ingress-nginx", "name": "ingress-nginx-controller"},
             "data": {"ssl-protocols": "TLSv1.2 TLSv1.3", "ssl-ecdh-curve": "X25519MLKEM768:X25519:secp384r1"}}]}),
        cmd(B + ["get", "certificates.cert-manager.io", "-A", "-o", "json"], {"items": [
            {"metadata": {"namespace": "shop", "name": "shop-cert"},
             "spec": {"dnsNames": ["shop.example.net"], "issuerRef": {"name": "letsencrypt"}}},
            {"metadata": {"namespace": "secure", "name": "api-cert"},
             "spec": {"dnsNames": ["api.example.net"], "privateKey": {"algorithm": "ECDSA", "size": 384},
                      "issuerRef": {"name": "internal-ca"}}}]}),
        cmd(B + ["get", "configmap", "istio", "-n", "istio-system", "-o", "json"], {"data": {
            "mesh": "defaultConfig:\n  discoveryAddress: istiod.istio-system.svc:15012\nmeshMTLS:\n  minProtocolVersion: TLSV1_2\n"}}),
    ]


def main():
    certs = make_certs()
    for name, cmds in (("aws", aws()), ("gcp", gcp(certs)), ("azure", azure(certs)), ("k8s", k8s(certs))):
        with open(os.path.join(HERE, f"{name}.json"), "w") as fh:
            json.dump({"collector": name, "synthetic": True, "commands": cmds}, fh, indent=1)
        print(f"wrote {name}.json ({len(cmds)} commands)")


if __name__ == "__main__":
    main()
