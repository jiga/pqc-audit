"""Server, SSH, IPsec, JVM and cloud (Terraform / CloudFormation / Kubernetes) configuration rules."""
import unittest

import helpers  # noqa: F401  (import path)

from pqcaudit.model import CLASSICALLY_BROKEN, PQ_PRESTANDARD, PQ_SAFE
from pqcaudit.scanners.configs import config_kinds, protocols_enabled, scan_config


def rules(text, rel):
    return sorted({f.rule_id for f in scan_config(text, rel)})


def by_rule(text, rel):
    out = {}
    for f in scan_config(text, rel):
        out.setdefault(f.rule_id, []).append(f)
    return out


class Kinds(unittest.TestCase):
    def test_detection(self):
        cases = [
            ("conf/httpd.conf", "SSLProtocol all\n", "apache"),
            ("lb/haproxy.cfg", "global\n", "haproxy"),
            ("x.yaml", "tls_minimum_protocol_version: TLSv1_2\n", "envoy"),
            ("traefik.yml", "minVersion: VersionTLS12\n", "traefik"),
            ("Caddyfile", "example.com\n", "caddy"),
            ("home/.ssh/config", "Host *\n", "ssh"),
            ("etc/ssl/openssl.cnf", "[req]\n", "openssl"),
            ("etc/swanctl/swanctl.conf", "", "strongswan"),
            ("etc/ipsec.conf", "conn x\n", "libreswan"),
            ("conf/security/java.security", "", "java-security"),
            ("conf/server.xml", '<Connector port="8443" />', "tomcat"),
            ("application.properties", "server.ssl.enabled-protocols=TLSv1.2\n", "spring"),
            ("k8s/ingress.yaml", "apiVersion: v1\n", "k8s"),
            ("infra/main.tf", "", "terraform"),
            ("cfn/stack.yaml", "Type: AWS::ElasticLoadBalancingV2::Listener\n", "cfn"),
        ]
        for rel, text, kind in cases:
            self.assertIn(kind, config_kinds(rel, text), rel)

    def test_protocol_lists(self):
        self.assertEqual(protocols_enabled("all -SSLv3 -TLSv1 -TLSv1.1"), {"TLS1.2", "TLS1.3"})
        self.assertEqual(protocols_enabled("-all +TLSv1.3"), {"TLS1.3"})
        self.assertEqual(protocols_enabled("TLSv1.2 TLSv1.3"), {"TLS1.2", "TLS1.3"})


class WebServers(unittest.TestCase):
    def test_apache(self):
        got = rules("SSLProtocol all -SSLv3\nSSLOpenSSLConfCmd Groups X25519:secp256r1\n", "conf/ssl.conf")
        self.assertEqual(got, ["CFG-APACHE-GROUPS", "CFG-APACHE-PROTOCOLS-LEGACY", "CFG-APACHE-PROTOCOLS-TLS12"])

    def test_haproxy(self):
        text = "global\n  ssl-default-bind-options ssl-min-ver TLSv1.0 no-tlsv13\n  ssl-default-bind-curves X25519:P-256\n"
        self.assertEqual(rules(text, "haproxy/haproxy.cfg"),
                         ["CFG-HAPROXY-GROUPS", "CFG-HAPROXY-MINVER", "CFG-HAPROXY-NO-TLS13"])

    def test_envoy_and_yaml_group_lists(self):
        text = ("tls_params:\n  tls_minimum_protocol_version: TLSv1_0\n  tls_maximum_protocol_version: TLSv1_2\n"
                "  ecdh_curves: [X25519, P-256]\n")
        self.assertEqual(rules(text, "envoy/envoy.yaml"),
                         ["CFG-ENVOY-GROUPS", "CFG-ENVOY-MAXVER-NO-TLS13", "CFG-ENVOY-MINVER"])
        multi = "tls_params:\n  ecdh_curves:\n    - X25519MLKEM768\n    - X25519\n"
        f = by_rule(multi, "envoy/envoy.yaml")["CFG-YAML-GROUPS"][0]
        self.assertEqual(f.line, 2)
        self.assertTrue(f.nist_pq_safe, "hybrid ML-KEM group listed first")

    def test_traefik_and_caddy(self):
        self.assertEqual(rules("tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n"
                               "      curvePreferences: [CurveP521, X25519]\n", "traefik/dynamic.yml"),
                         ["CFG-TRAEFIK-GROUPS", "CFG-TRAEFIK-MINVER"])
        self.assertEqual(rules("example.com {\n  tls {\n    protocols tls1.2\n    curves x25519 secp256r1\n  }\n}\n",
                               "Caddyfile"), ["CFG-CADDY-GROUPS", "CFG-CADDY-PROTOCOLS"])

    def test_nginx_default_groups(self):
        got = rules("server {\n  listen 443 ssl;\n  ssl_certificate /etc/x.crt;\n  ssl_protocols TLSv1.3;\n}\n",
                    "nginx/site.conf")
        self.assertEqual(got, ["CFG-NGINX-GROUPS-DEFAULT"], "TLS 1.3 only is fine; the groups come from OpenSSL")


class SSH(unittest.TestCase):
    def test_removal_lists_enable_nothing(self):
        text = ("KexAlgorithms -diffie-hellman-group1-sha1,diffie-hellman-group14-sha1\nHostKeyAlgorithms -ssh-dss\n"
                "Ciphers -3des-cbc,aes128-cbc\nMACs -hmac-md5\n")
        self.assertEqual(rules(text, "etc/ssh/ssh_config"), [])
        self.assertEqual(rules(text, "etc/ssh/sshd_config"), ["CFG-SSH-KEX-DEFAULT"],
                         "a removal-only KexAlgorithms line still relies on the defaults")

    def test_append_lists_are_reported(self):
        fs = by_rule("KexAlgorithms +diffie-hellman-group14-sha1\nCiphers +3des-cbc\n", "etc/ssh/sshd_config")
        self.assertEqual(fs["CFG-SSH-KEX"][0].status, CLASSICALLY_BROKEN)
        self.assertIn("CFG-SSH-CIPHERS", fs)
        self.assertNotIn("CFG-SSH-KEX-DEFAULT", fs)

    def test_kex_choices(self):
        cases = {"mlkem768x25519-sha256,curve25519-sha256": "mlkem768x25519-sha256",
                 "mlkem1024nistp384-sha384": "mlkem1024nistp384-sha384",
                 "mlkem768nistp256-sha256": "mlkem768nistp256-sha256",
                 "sntrup761x25519-sha512@openssh.com,curve25519-sha256": "sntrup761x25519-sha512",
                 "curve25519-sha256,ecdh-sha2-nistp256": "ECDH"}
        for value, alg in cases.items():
            f = by_rule(f"KexAlgorithms {value}\n", "etc/ssh/sshd_config")["CFG-SSH-KEX"][0]
            self.assertEqual(f.algorithm.lower(), alg.lower(), value)
        f = by_rule("KexAlgorithms sntrup761x25519-sha512\n", "etc/ssh/sshd_config")["CFG-SSH-KEX"][0]
        self.assertEqual(f.status, PQ_PRESTANDARD)

    def test_host_keys(self):
        fs = by_rule("HostKey /etc/ssh/ssh_host_dsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key\n", "etc/ssh/sshd_config")
        titles = sorted(f.title for f in fs["CFG-SSH-HOSTKEY"])
        self.assertIn("SHA-1 SSH signatures accepted", titles)
        exp = by_rule("HostKeyAlgorithms ssh-mldsa44-ed25519-cert-v01@openssh.com,mldsa44-ed25519@openssh.com\n",
                      "etc/ssh/sshd_config")["CFG-SSH-HOSTKEYALGS"]
        self.assertTrue(any(f.status == PQ_PRESTANDARD for f in exp), "OpenSSH 10.4 experimental name")
        pq_only = by_rule("HostKeyAlgorithms ssh-mldsa44-ed25519\n", "etc/ssh/sshd_config")["CFG-SSH-HOSTKEYALGS"]
        self.assertEqual([f.title for f in pq_only],
                         ["SSH post-quantum hybrid signatures (ML-DSA-44 + Ed25519) enabled"])

    def test_weak_ciphers(self):
        f = by_rule("Ciphers aes128-cbc,arcfour\n", "etc/ssh/ssh_config")["CFG-SSH-CIPHERS"][0]
        self.assertEqual(f.algorithm, "RC4")


class OpenSSLIPsecJava(unittest.TestCase):
    def test_openssl_cnf(self):
        self.assertEqual(rules("[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = X25519:P-256\n", "ssl/openssl.cnf"),
                         ["CFG-OPENSSL-GROUPS", "CFG-OPENSSL-MINPROTO"])

    def test_ipsec_proposals(self):
        weak = by_rule("connections {\n  c {\n    proposals = aes256-sha256-modp1024\n  }\n}\n", "swanctl/swanctl.conf")
        statuses = sorted(f.status for f in weak["CFG-STRONGSWAN-PROPOSALS"])
        self.assertIn(CLASSICALLY_BROKEN, statuses)
        pq = by_rule("proposals = aes256-sha384-ecp384-ke1_mlkem1024\n", "swanctl.conf")["CFG-STRONGSWAN-PROPOSALS"][0]
        self.assertEqual((pq.algorithm, pq.status), ("ML-KEM-1024", PQ_SAFE))
        mid = by_rule("proposals = aes256-sha256-x25519-ke1_mlkem768\n", "swanctl.conf")["CFG-STRONGSWAN-PROPOSALS"][0]
        self.assertEqual(mid.algorithm, "ML-KEM-768")
        self.assertEqual(rules("conn vpn\n  ike=aes256-sha2;dh19\n", "etc/ipsec.conf"), ["CFG-LIBRESWAN-IKE"])

    def test_java_security(self):
        fs = by_rule("jdk.tls.disabledAlgorithms=SSLv3, TLSv1, RC4\njdk.tls.namedGroups=x25519,secp256r1\n",
                     "conf/security/java.security")
        self.assertEqual(fs["CFG-JAVA-DISABLED"][0].algorithm, "TLS1.1")
        self.assertIn("CFG-JAVA-NAMEDGROUPS", fs)
        ok = "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, RC4\n"
        self.assertNotIn("CFG-JAVA-DISABLED", rules(ok, "java.security"))

    def test_tomcat_and_spring(self):
        self.assertEqual(rules('<Connector port="8443" sslEnabledProtocols="TLSv1.2,TLSv1.1" />', "conf/server.xml"),
                         ["CFG-TOMCAT-PROTOCOLS-LEGACY", "CFG-TOMCAT-PROTOCOLS-NO-TLS13"])
        self.assertEqual(rules("server.ssl.enabled-protocols=TLSv1.2\n", "application.properties"),
                         ["CFG-SPRING-PROTOCOLS-NO-TLS13"])


class Kubernetes(unittest.TestCase):
    def test_ingress_and_istio(self):
        text = ('apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-protocols: "TLSv1.2 TLSv1.3"\n'
                '  ssl-ecdh-curve: X25519:prime256v1\n---\napiVersion: networking.istio.io/v1\nkind: Gateway\n'
                'spec:\n  servers:\n  - tls:\n      minProtocolVersion: TLSV1_2\n')
        self.assertEqual(rules(text, "k8s/ingress.yaml"),
                         ["CFG-ISTIO-MINVER", "CFG-K8S-INGRESS-GROUPS", "CFG-K8S-INGRESS-PROTOCOLS-TLS12"])

    def test_cert_manager_defaults_to_rsa(self):
        text = ("apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: web\nspec:\n  secretName: web\n"
                "---\napiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: api\nspec:\n  privateKey:\n"
                "    algorithm: ECDSA\n    size: 384\n")
        fs = by_rule(text, "k8s/certs.yaml")["K8S-CERTMANAGER-KEY"]
        self.assertEqual([(f.algorithm, f.line) for f in fs], [("RSA", 2), ("ECDSA", 14)])
        self.assertIn("defaults to RSA 2048", fs[0].evidence)
        self.assertEqual(fs[1].curve, "P-384")


class Terraform(unittest.TestCase):
    def test_resource_blocks(self):
        text = '''
resource "aws_lb_listener" "web" {
  protocol = "HTTPS"
  port     = 443
}
resource "aws_acm_certificate" "site" {
  domain_name = "example.com"
}
resource "aws_acm_certificate" "ec" {
  domain_name   = "api.example.com"
  key_algorithm = "EC_prime256v1"
}
resource "tls_private_key" "ssh" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}
resource "tls_private_key" "ed" {
  algorithm = "ED25519"
}
resource "azurerm_key_vault_certificate" "c" {
  certificate_policy {
    key_properties {
      key_type = "RSA"
      key_size = 4096
    }
  }
}
'''
        fs = by_rule(text, "infra/main.tf")
        self.assertIn("TF-AWS-LB-LISTENER", fs)
        acm = fs["TF-AWS-ACM-CERTIFICATE"][0]
        self.assertEqual((acm.algorithm, acm.key_size), ("RSA", 2048))
        self.assertIn("ACM default", acm.evidence)
        self.assertEqual(fs["CFG-AWS-ACM-KEYALG"][0].algorithm, "ECDSA")
        keys = sorted((f.algorithm, f.curve or "") for f in fs["TF-TLS-PRIVATE-KEY"])
        self.assertEqual(keys, [("ECDSA", "P-384"), ("EdDSA", "")])
        az = fs["TF-AZURERM-KEY-VAULT-CERTIFICATE"][0]
        self.assertEqual((az.algorithm, az.key_size), ("RSA", 4096))

    def test_tls_policies(self):
        cases = [
            ('minimum_protocol_version = "TLSv1.2_2021"', "CFG-AWS-CLOUDFRONT-MINPROTO", "TLS1.2"),
            ('minimum_protocol_version = "TLSv1"', "CFG-AWS-CLOUDFRONT-MINPROTO", "TLS1.0"),
            ('tls_security_policy = "Policy-Min-TLS-1-0-2019-07"', "CFG-AWS-OPENSEARCH-TLS", "TLS1.0"),
            ('tls_security_policy = "Policy-Min-TLS-1-2-PFS-2023-10"', "CFG-AWS-OPENSEARCH-TLS", "TLS1.2"),
            ('security_policy = "TLS_1_0"', "CFG-AWS-APIGW-POLICY", "TLS1.0"),
            ('ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"', "CFG-AWS-ELB-POLICY",
             "X25519MLKEM768/SecP384r1MLKEM1024"),
            ('security_policy_name = "TransferSecurityPolicy-2024-01"', "CFG-AWS-TRANSFER-POLICY", "ECDH"),
            ('policy_name = "AppGwSslPolicy20150501"', "CFG-AZURE-APPGW-POLICY", "TLS1.0"),
        ]
        for line, rid, alg in cases:
            fs = by_rule(line + "\n", "infra/main.tf")
            self.assertIn(alg, [f.algorithm for f in fs.get(rid, [])], line)
        self.assertEqual(rules('minimum_protocol_version = var.min_tls\n', "infra/main.tf"), [], "references are skipped")
        self.assertEqual(rules('minimum_protocol_version = "TLSv1.3_2025"\n', "infra/main.tf"), [])
        for pol, legacy in (("ELBSecurityPolicy-TLS13-1-0-2021-06", True), ("ELBSecurityPolicy-TLS13-1-1-2021-06", True),
                            ("ELBSecurityPolicy-TLS13-1-2-2021-06", False), ("ELBSecurityPolicy-TLS13-1-3-2021-06", False)):
            algs = [f.algorithm for f in by_rule(f'ssl_policy = "{pol}"\n', "infra/main.tf")["CFG-AWS-ELB-POLICY"]]
            self.assertEqual("TLS1.0" in algs, legacy, pol)
        cnsa = by_rule('ssl_policy = "ELBSecurityPolicy-TLS13-1-3-CNSA2-2026-01"\n', "infra/main.tf")["CFG-AWS-ELB-POLICY"]
        self.assertEqual([(f.algorithm, f.cnsa2_compliant) for f in cnsa], [("MLKEM1024", True)])

    def test_key_specs(self):
        cases = [
            ('customer_master_key_spec = "ML_DSA_65"', "CFG-AWS-KMS-SPEC", ("ML-DSA-65", "signature")),
            ('key_spec = "RSA_4096"', "CFG-AWS-KMS-SPEC", ("RSA", "signature")),
            ('key_spec = "ECC_NIST_P384"', "CFG-AWS-KMS-SPEC", ("ECDSA", "signature")),
            ('key_spec = "ECC_SECG_P256K1"', "CFG-AWS-KMS-SPEC", ("ECDSA", "signature")),
            ('key_spec = "ML_KEM_768"', "CFG-AWS-KMS-SPEC", ("ML-KEM-768", "kem")),
            ('algorithm = "RSA_DECRYPT_OAEP_3072_SHA256"', "CFG-GCP-KMS-ALG", ("RSA", "pke")),
            ('algorithm = "EC_SIGN_P256_SHA256"', "CFG-GCP-KMS-ALG", ("ECDSA", "signature")),
            ('algorithm = "PQ_SIGN_SLH_DSA_SHA2_128S"', "CFG-GCP-KMS-ALG", ("SLH-DSA", "signature")),
            ('key_type = "EC-HSM"', "CFG-AZURE-KV-KEYTYPE", ("ECDSA", "signature")),
        ]
        for line, rid, (alg, prim) in cases:
            fs = by_rule(line + "\n", "infra/kms.tf").get(rid, [])
            self.assertEqual([(f.algorithm, f.primitive) for f in fs], [(alg, prim)], line)
        oaep = by_rule('algorithm = "RSA_DECRYPT_OAEP_3072_SHA256"\n', "infra/kms.tf")["CFG-GCP-KMS-ALG"][0]
        self.assertEqual((oaep.key_size, oaep.function), (3072, "data-at-rest"))
        for line, rid in (('key_spec = "ECC_NIST_EDWARDS25519"', "CFG-AWS-KMS-SPEC"),
                          ('algorithm = "EC_SIGN_ED25519"', "CFG-GCP-KMS-ALG")):
            ed = by_rule(line + "\n", "infra/kms.tf")[rid]
            self.assertEqual([(f.algorithm, f.curve, f.extra.get("nsa_flagged")) for f in ed],
                             [("EdDSA", "Ed25519", "EdDSA")], line)
        acm = by_rule('key_algorithm = "EC_prime256v1"\n', "infra/acm.tf")["CFG-AWS-ACM-KEYALG"]
        self.assertEqual([(f.algorithm, f.curve) for f in acm], [("ECDSA", "P-256")])
        k1 = by_rule('key_spec = "ECC_SECG_P256K1"\n', "infra/kms.tf")["CFG-AWS-KMS-SPEC"][0]
        self.assertEqual(k1.curve, "secp256k1")
        for sym in ("SYMMETRIC_DEFAULT", "HMAC_256"):
            self.assertEqual(rules(f'key_spec = "{sym}"\n', "infra/kms.tf"), [], sym)

    def test_rds_ca(self):
        fs = by_rule('ca_cert_identifier = "rds-ca-ecc384-g1"\nca_cert_identifier = "rds-ca-rsa4096-g1"\n',
                     "infra/db.tf")["CFG-AWS-RDS-CA"]
        self.assertEqual([(f.algorithm, f.curve or f.key_size) for f in fs], [("ECDSA", "P-384"), ("RSA", 4096)])

    def test_cloudformation(self):
        text = ("Resources:\n  Listener:\n    Type: AWS::ElasticLoadBalancingV2::Listener\n    Properties:\n"
                "      SslPolicy: ELBSecurityPolicy-2016-08\n")
        algs = sorted(f.algorithm for f in by_rule(text, "cfn/lb.yaml")["CFG-AWS-ELB-POLICY"])
        self.assertEqual(algs, ["ECDH", "TLS1.0"])


if __name__ == "__main__":
    unittest.main()
