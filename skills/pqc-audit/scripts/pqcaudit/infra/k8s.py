"""Kubernetes collector (read-only kubectl get).

* TLS secrets: fetched with a jsonpath that returns ONLY tls.crt - private keys never leave the API server output
  filter, are never parsed and never written.
* Ingresses / Gateway API listeners / LoadBalancer services: TLS hostnames (probe targets) and inventory.
* ingress-nginx controller ConfigMap: ssl-protocols / ssl-ecdh-curve.
* cert-manager Certificates: private-key algorithm and size (RSA-2048 when unset).
* Istio mesh config: ecdhCurves / minProtocolVersion.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from ..asn1 import parse_pem_blocks
from ..scanners.configs import _groups_findings, _keyalg_findings, _min_version_findings, _proto_findings
from ..scanners.material import _cert_findings
from .base import Collector, b64, info, unknown

SECRET_JSONPATH = ('jsonpath={range .items[*]}{.metadata.namespace}{"\\t"}{.metadata.name}{"\\t"}'
                   '{.data.tls\\.crt}{"\\n"}{end}')


class K8sCollector(Collector):
    name = "k8s"

    def collect(self) -> None:
        if not self.r.have("kubectl"):
            self.errors.append({"command": "kubectl", "error": "kubectl not found"})
            return
        ctx = getattr(self.args, "kube_context", None)
        if not ctx:
            ctx = (self.sh(["kubectl", "config", "current-context"]) or "").strip()
            if not ctx:
                return
        self.ctx = ctx
        self.base = ["kubectl", "--context", ctx]
        self.target = f"k8s:{ctx}"
        namespaces: Optional[List[str]] = getattr(self.args, "namespace", None)
        scopes = [["-n", ns] for ns in namespaces] if namespaces else [["-A"]]
        server = self.sh(self.base + ["config", "view", "--minify", "-o",
                                      "jsonpath={.clusters[0].cluster.server}"], quiet=True)
        m = re.match(r"https://([^/:]+)(?::(\d+))?", (server or "").strip())
        if m:
            self.host(m.group(1), int(m.group(2) or 443), "kubernetes API server")
        self.service_endpoints: Dict[str, List[Tuple[str, int]]] = {}   # "ns/name" -> load balancer endpoints
        for sc in scopes:
            self._secrets(sc)
            self._ingresses(sc)
            self._gateways(sc)
            self._services(sc)
            self._ingress_nginx(sc)
            self._cert_manager(sc)
        if namespaces and "istio-system" not in namespaces:
            self.notes.append(f"The collector did not read the Istio mesh config (istio-system). It is outside "
                              f"--namespace {', '.join(namespaces)}")
        else:
            self._istio()

    def comp(self, ns: str) -> str:
        return f"k8s:{self.ctx}/{ns}"

    def res(self, ns: str, kind: str, name: str) -> str:
        return f"k8s:{self.ctx}/{ns}/{kind}/{name}"

    def _items(self, sc: List[str], what: str, quiet: bool = True) -> List[Dict[str, Any]]:
        d = self.js(self.base + ["get", what] + sc + ["-o", "json"], quiet=quiet)
        return (d or {}).get("items", []) if isinstance(d, dict) else []

    # ------------------------------------------------------------------ secrets
    def _secrets(self, sc: List[str]) -> None:
        out = self.sh(self.base + ["get", "secrets"] + sc + ["--field-selector", "type=kubernetes.io/tls",
                                                            "-o", SECRET_JSONPATH])
        for line in (out or "").splitlines():
            parts = line.split("\t")
            if len(parts) < 3 or not parts[2].strip():
                continue
            ns, name, crt = parts[0], parts[1], parts[2]
            self.stats["tls_secrets"] += 1
            try:
                pem = b64(crt).decode("utf-8", "replace")
            except ValueError:
                continue
            for idx, (label, _off, inf) in enumerate(parse_pem_blocks(pem)):
                if inf.get("type") != "certificate":
                    continue
                for f in _cert_findings(inf, self.res(ns, "secret", name), 0, label):
                    f.extra["chain_index"] = idx
                    self.keep(f, self.comp(ns), extra={"k8s_secret": f"{ns}/{name}"} if idx == 0 else None)

    # ------------------------------------------------------------ ingress-ish
    def _ingresses(self, sc: List[str]) -> None:
        for it in self._items(sc, "ingresses"):
            md, spec = it.get("metadata", {}), it.get("spec", {})
            ns, name = md.get("namespace", "default"), md.get("name", "?")
            tls_hosts = sorted({h for t in spec.get("tls") or [] for h in t.get("hosts") or []})
            for h in tls_hosts:
                self.host(h, 443, f"ingress {ns}/{name}", resource=self.res(ns, "ingress", name))
            if not tls_hosts:
                continue
            cls = spec.get("ingressClassName") or md.get("annotations", {}).get("kubernetes.io/ingress.class", "")
            secrets = sorted({t.get("secretName") for t in spec.get("tls") or [] if t.get("secretName")})
            ann = md.get("annotations") or {}
            self.add("K8S-INGRESS-TLS", dict(
                algorithm="TLS", primitive="protocol", function="transport", remediation="tls-config",
                title="Ingress terminates TLS", confidence="medium",
                evidence=f"hosts {', '.join(tls_hosts)[:120]}; class {cls or '(default)'}; secret {', '.join(secrets)}",
                status_override=info("TLS endpoint inventory. Probe the hosts to see the negotiated group")),
                self.res(ns, "ingress", name), self.comp(ns), host=tls_hosts[0])
            for key, fn in (("nginx.ingress.kubernetes.io/ssl-protocols", _proto_findings),):
                if ann.get(key):
                    for d in fn(ann[key]):
                        self.add("K8S-INGRESS-PROTOCOLS", d, self.res(ns, "ingress", name), self.comp(ns),
                                 snippet=f"{key}: {ann[key]}", host=tls_hosts[0])

    def _gateways(self, sc: List[str]) -> None:
        for it in self._items(sc, "gateways.gateway.networking.k8s.io"):
            md = it.get("metadata", {})
            ns, name = md.get("namespace", "default"), md.get("name", "?")
            for ls in it.get("spec", {}).get("listeners") or []:
                if ls.get("protocol") in ("HTTPS", "TLS") and ls.get("hostname"):
                    self.host(ls["hostname"], int(ls.get("port") or 443), f"gateway {ns}/{name}")

    def _services(self, sc: List[str]) -> None:
        for it in self._items(sc, "services"):
            spec = it.get("spec", {})
            if spec.get("type") != "LoadBalancer":
                continue
            md = it.get("metadata", {})
            for ing in (it.get("status", {}).get("loadBalancer", {}) or {}).get("ingress") or []:
                h = ing.get("hostname") or ing.get("ip")
                for p in spec.get("ports") or []:
                    if p.get("port") in (443, 8443, 6443, 22) or "https" in str(p.get("name", "")):
                        self.host(h, int(p["port"]), f"service {md.get('namespace')}/{md.get('name')}")
                        self.service_endpoints.setdefault(f"{md.get('namespace')}/{md.get('name')}", []).append(
                            (h, int(p["port"])))

    # ------------------------------------------------------------ controllers
    def _ingress_nginx(self, sc: List[str]) -> None:
        d = self.js(self.base + ["get", "configmaps"] + sc + ["-l", "app.kubernetes.io/name=ingress-nginx", "-o",
                                                             "json"], quiet=True)
        for it in (d or {}).get("items", []) if isinstance(d, dict) else []:
            md, data = it.get("metadata", {}), it.get("data") or {}
            ns, name = md.get("namespace", "?"), md.get("name", "?")
            if "controller" not in name:
                continue
            res = self.res(ns, "configmap", name)
            for h, port in self.service_endpoints.get(f"{ns}/{name}", []):   # the controller's own Service
                if port != 22:
                    self.serves(res, h, port)
            if data.get("ssl-protocols"):
                for x in _proto_findings(data["ssl-protocols"]):
                    self.add("K8S-NGINX-PROTOCOLS", x, res, self.comp(ns), snippet=f"ssl-protocols: {data['ssl-protocols']}")
            if data.get("ssl-ecdh-curve"):
                for x in _groups_findings(data["ssl-ecdh-curve"]):
                    self.add("K8S-NGINX-GROUPS", x, res, self.comp(ns), snippet=f"ssl-ecdh-curve: {data['ssl-ecdh-curve']}")
            else:
                self.add("K8S-NGINX-GROUPS", dict(
                    algorithm="ECDH", primitive="key-agreement", function="key-establishment", remediation="tls-config",
                    title="ingress-nginx uses library-default key-exchange groups", confidence="low",
                    evidence="ssl-ecdh-curve is not set. The groups depend on the OpenSSL of the controller image "
                             "(post-quantum only if >= 3.5)",
                    status_override=unknown("The group list is not pinned. Probe an ingress host to confirm")),
                    res, self.comp(ns), snippet="ssl-ecdh-curve: (unset)")

    def _cert_manager(self, sc: List[str]) -> None:
        for it in self._items(sc, "certificates.cert-manager.io"):
            md, spec = it.get("metadata", {}), it.get("spec", {})
            ns, name = md.get("namespace", "default"), md.get("name", "?")
            pk = spec.get("privateKey") or {}
            alg = pk.get("algorithm") or "RSA"
            size = pk.get("size")
            for h in spec.get("dnsNames") or []:
                self.host(h, 443, f"cert-manager {ns}/{name}", resource=self.res(ns, "certificate", name))
            for d in _keyalg_findings(alg, str(size) if size else None, None, f"cert-manager Certificate {name}",
                                      function="certificate", remediation="cert-reissue"):
                d.setdefault("nsa_action", 4)
                self.add("K8S-CERTMANAGER-KEY", d, self.res(ns, "certificate", name), self.comp(ns), action=4,
                         snippet=f"privateKey.algorithm: {pk.get('algorithm') or '(unset: RSA)'} size: {size or '(default)'}",
                         extra={"issuer": (spec.get("issuerRef") or {}).get("name"),
                                **({"k8s_secret": f"{ns}/{spec['secretName']}"} if spec.get("secretName") else {})})

    def _istio(self) -> None:
        d = self.js(self.base + ["get", "configmap", "istio", "-n", "istio-system", "-o", "json"], quiet=True)
        mesh = ((d or {}).get("data") or {}).get("mesh", "") if isinstance(d, dict) else ""
        if not mesh:
            return
        res = self.res("istio-system", "configmap", "istio")
        m = re.search(r"ecdhCurves:\s*\n((?:\s*-\s*\S+\s*\n?)+)", mesh)
        if m:
            value = " ".join(re.findall(r"-\s*['\"]?([\w\-]+)", m.group(1)))
            for x in _groups_findings(value):
                self.add("K8S-ISTIO-GROUPS", x, res, self.comp("istio-system"), snippet=f"ecdhCurves: {value}")
        else:
            self.add("K8S-ISTIO-GROUPS", dict(
                algorithm="ECDH", primitive="key-agreement", function="key-establishment", remediation="tls-config",
                title="Istio mTLS uses default key-exchange groups", confidence="low",
                evidence="meshConfig.tlsDefaults.ecdhCurves is not set. Mesh mTLS follows the defaults of the proxy",
                status_override=unknown("Pin ecdhCurves (X25519MLKEM768 or SecP384r1MLKEM1024) after you verify "
                                        "that the proxy supports them")),
                res, self.comp("istio-system"), snippet="tlsDefaults.ecdhCurves: (unset)")
        m = re.search(r"minProtocolVersion:\s*(\S+)", mesh)
        if m:
            for x in _min_version_findings(m.group(1).replace("TLSV", "TLS").replace("_", ".")):
                self.add("K8S-ISTIO-MINVERSION", x, res, self.comp("istio-system"), snippet=m.group(0))
