"""Dependency manifests, runtime pins and container base images: one case per ecosystem parser."""
import json
import unittest

import helpers  # noqa: F401  (import path)

from pqcaudit.model import INFO, PQ_PRESTANDARD, PQ_SAFE, QUANTUM_VULNERABLE
from pqcaudit.scanners.deps import manifest_kind, scan_manifest


def scan(name, text):
    kind = manifest_kind(name)
    assert kind, f"{name} is not recognised as a manifest"
    return scan_manifest(kind, text, name)


def libs(findings):
    """{package: rule_id} for library findings."""
    return {f.extra["package"]: f.rule_id for f in findings if "package" in f.extra}


def runtimes(findings):
    """{(runtime, version): rule_id} for runtime findings."""
    return {(f.extra["runtime"], f.extra["version"]): f.rule_id for f in findings if "runtime" in f.extra}


class ManifestKinds(unittest.TestCase):
    def test_names(self):
        cases = {"requirements-dev.txt": "pypi", "requirements.in.txt": "pypi", "constraints.txt": "pypi",
                 "svc/App.csproj": "nuget", "Directory.Build.props": "nuget", "Dockerfile.prod": "docker",
                 "api.dockerfile": "docker", "Containerfile": "docker", "go.mod": "go", "uv.lock": "pypi-lock",
                 "README.md": None, "requirements.md": None}
        for name, kind in cases.items():
            self.assertEqual(manifest_kind(name), kind, name)


class Libraries(unittest.TestCase):
    def test_pypi_requirements(self):
        fs = scan("requirements-dev.txt", "PyJWT==2.8.0  # tokens\nkyber-py==0.1\nliboqs-python>=0.10\n-r base.txt\n"
                                          "PyJWT==2.8.0\nrequests\n")
        self.assertEqual(libs(fs), {"pyjwt": "DEP-CRYPTO-LIB", "kyber-py": "DEP-PRESTANDARD-PQ",
                                    "liboqs-python": "DEP-PQ-LIB"})
        self.assertEqual(len(fs), 3, "a repeated requirement is reported once")
        status = {f.extra["package"]: f.status for f in fs}
        self.assertEqual(status["kyber-py"], PQ_PRESTANDARD)
        self.assertEqual(status["liboqs-python"], PQ_SAFE)
        pq = next(f for f in fs if f.rule_id == "DEP-PQ-LIB")
        self.assertTrue(pq.extra["positive_signal"])
        self.assertFalse(pq.cnsa2_compliant, "a PQ library is a capability; CNSA 2.0 depends on the parameter set")

    def test_pyproject_and_locks(self):
        toml = ('[project]\ndependencies = ["cryptography>=42", "pynacl"]\n'
                '[tool.poetry.dependencies]\npycryptodome = "^3.20"\nparamiko = {version = "3.4"}\n')
        self.assertEqual(set(libs(scan("pyproject.toml", toml))), {"cryptography", "pynacl", "pycryptodome", "paramiko"})
        lock = 'name = "rsa"\nversion = "4.9"\n\nname = "idna"\nversion = "3.7"\n'
        self.assertEqual(libs(scan("poetry.lock", lock)), {"rsa": "DEP-CRYPTO-LIB"})

    def test_npm(self):
        pkg = json.dumps({"dependencies": {"jose": "^5"}, "devDependencies": {"@noble/post-quantum": "0.2"},
                          "engines": {"node": "20.x"}})
        fs = scan("package.json", pkg)
        self.assertEqual(libs(fs), {"jose": "DEP-CRYPTO-LIB", "@noble/post-quantum": "DEP-PQ-LIB"})
        self.assertEqual(runtimes(fs), {("node", "20"): "RUNTIME-NO-PQ"})
        lower_bound = json.dumps({"engines": {"node": ">=18"}})
        self.assertEqual(runtimes(scan("package.json", lower_bound)), {}, "a lower bound does not pin the runtime")
        lock = json.dumps({"packages": {"": {}, "node_modules/node-forge": {"version": "1.3.1"},
                                        "node_modules/a/node_modules/crystals-kyber": {"version": "5.1"}}})
        self.assertEqual(libs(scan("package-lock.json", lock)),
                         {"node-forge": "DEP-CRYPTO-LIB", "crystals-kyber": "DEP-PRESTANDARD-PQ"})

    def test_invalid_json_is_ignored(self):
        for name in ("package.json", "package-lock.json", "composer.json"):
            self.assertEqual(scan(name, "{not json"), [], name)

    def test_go(self):
        gomod = ("module example.com/x\n\ngo 1.22\n\nrequire (\n\tgithub.com/cloudflare/circl v1.3.7\n"
                 "\tgolang.org/x/crypto v0.21.0\n\tgithub.com/golang-jwt/jwt/v5 v5.2.1\n)\n")
        fs = scan("go.mod", gomod)
        self.assertEqual(libs(fs), {"github.com/cloudflare/circl": "DEP-PQ-LIB", "golang.org/x/crypto": "DEP-CRYPTO-LIB",
                                    "github.com/golang-jwt/jwt/v5": "DEP-CRYPTO-LIB"})
        self.assertEqual(runtimes(fs), {("go", "1.22"): "RUNTIME-NO-PQ"})
        self.assertEqual(runtimes(scan("go.mod", "module x\ngo 1.22\ntoolchain go1.24.1\n")),
                         {("go", "1.24.1"): "RUNTIME-PQ-CAPABLE"}, "the toolchain line wins over the go line")

    def test_maven_and_gradle(self):
        pom = ("<project><properties><java.version>1.8</java.version></properties><dependencies>"
               "<dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId>"
               "<version>1.78</version></dependency>"
               "<dependency><groupId>junit</groupId><artifactId>junit</artifactId></dependency>"
               "</dependencies></project>")
        fs = scan("pom.xml", pom)
        self.assertEqual(libs(fs), {"org.bouncycastle:bcprov-jdk18on": "DEP-CRYPTO-LIB"})
        self.assertEqual(fs[0].extra["library_kind"], "dual")
        self.assertEqual(runtimes(fs), {("java", "8"): "RUNTIME-NO-PQ"})
        gradle = 'dependencies { implementation "io.jsonwebtoken:jjwt-api:0.12.5" }\nsourceCompatibility = JavaVersion.VERSION_21\n'
        fs = scan("build.gradle", gradle)
        self.assertEqual(libs(fs), {"io.jsonwebtoken:jjwt-api": "DEP-CRYPTO-LIB"})
        self.assertEqual(runtimes(fs), {("java", "21"): "RUNTIME-NO-PQ"})
        kts = 'java { toolchain { languageVersion.set(JavaLanguageVersion.of(24)) } }\n'
        self.assertEqual(runtimes(scan("build.gradle.kts", kts)), {("java", "24"): "RUNTIME-PQ-CAPABLE"})

    def test_cargo(self):
        cargo = ('[package]\nname = "x"\nversion = "0.1.0"\n[dependencies]\nring = "0.17"\n'
                 'ml-kem = { version = "0.2", features = ["deterministic"] }\npqc_kyber = "0.7"\n'
                 '[dev-dependencies]\nrsa = "0.9"\n[features]\nopenssl = []\n')
        self.assertEqual(libs(scan("Cargo.toml", cargo)), {"ring": "DEP-CRYPTO-LIB", "ml-kem": "DEP-PQ-LIB",
                                                           "pqc_kyber": "DEP-PRESTANDARD-PQ", "rsa": "DEP-CRYPTO-LIB"})

    def test_hd_wallet_libraries(self):
        # BIP-32 libraries are inventory rows like the other wallet libraries: listed, not scored
        npm = json.dumps({"dependencies": {"@scure/bip32": "^1.4.0", "bip32": "^4.0.0", "hdkey": "2.1.0"}})
        pypi = "bip32==3.4\nbip-utils==2.9.3\nbip_utils>=2\n"
        gomod = "module example.com/x\n\nrequire github.com/tyler-smith/go-bip32 v1.0.0\n"
        cargo = '[package]\nname = "x"\nversion = "0.1.0"\n[dependencies]\nbip32 = "0.5"\n'
        for name, text, want in (("package.json", npm, {"@scure/bip32", "bip32", "hdkey"}),
                                 ("requirements.txt", pypi, {"bip32", "bip-utils"}),
                                 ("go.mod", gomod, {"github.com/tyler-smith/go-bip32"}),
                                 ("Cargo.toml", cargo, {"bip32"})):
            fs = [f for f in scan(name, text) if "package" in f.extra]
            self.assertEqual({f.extra["package"] for f in fs}, want, name)
            for f in fs:
                self.assertEqual((f.rule_id, f.status, f.extra["library_kind"]),
                                 ("DEP-CRYPTO-LIB", INFO, "classical"), f.extra["package"])
                self.assertIn("HD wallet keys", f.evidence + f.title + json.dumps(f.extra), f.extra["package"])

    def test_ruby_php_dotnet_swift(self):
        self.assertEqual(set(libs(scan("Gemfile", "source 'https://rubygems.org'\ngem 'jwt', '~> 2.7'\ngem \"rbnacl\"\n"))),
                         {"jwt", "rbnacl"})
        self.assertEqual(set(libs(scan("Gemfile.lock", "GEM\n  specs:\n    openssl (3.2.0)\n    rake (13.1.0)\n"))),
                         {"openssl"})
        composer = json.dumps({"require": {"firebase/php-jwt": "^6.10"}, "require-dev": {"phpseclib/phpseclib": "3.0"}})
        self.assertEqual(set(libs(scan("composer.json", composer))), {"firebase/php-jwt", "phpseclib/phpseclib"})
        csproj = ('<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>'
                  '<ItemGroup><PackageReference Include="BouncyCastle.Cryptography" Version="2.3.0" /></ItemGroup></Project>')
        fs = scan("src/App.csproj", csproj)
        self.assertEqual(set(libs(fs)), {"BouncyCastle.Cryptography"})
        self.assertEqual(runtimes(fs), {("dotnet", "8.0"): "RUNTIME-NO-PQ"})
        self.assertEqual(set(libs(scan("packages.config", '<packages><package id="Portable.BouncyCastle" version="1.9.0" />'
                                                         '</packages>'))), {"Portable.BouncyCastle"})
        swift = '.package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),'
        self.assertEqual(set(libs(scan("Package.swift", swift))), {"swift-crypto"})
        self.assertEqual(set(libs(scan("Podfile", "pod 'OpenSSL-Universal', '~> 1.1'\n"))), {"OpenSSL-Universal"})


class Runtimes(unittest.TestCase):
    def test_version_files(self):
        self.assertEqual(runtimes(scan(".nvmrc", "v18.19.0\n")), {("node", "18.19.0"): "RUNTIME-NO-PQ"})
        self.assertEqual(runtimes(scan(".node-version", "24.1.0")), {("node", "24.1.0"): "RUNTIME-PQ-CAPABLE"})
        self.assertEqual(runtimes(scan(".java-version", "21\n")), {("java", "21"): "RUNTIME-NO-PQ"})
        self.assertEqual(scan(".nvmrc", "\n"), [], "an empty version file pins nothing")
        tools = "golang 1.23.4\nnodejs 22.11.0\njava temurin-21.0.2\ndotnet 10.0.100\nruby 3.3.0\n"
        self.assertEqual(runtimes(scan(".tool-versions", tools)), {
            ("go", "1.23.4"): "RUNTIME-NO-PQ", ("node", "22.11.0"): "RUNTIME-NO-PQ",
            ("java", "21.0.2"): "RUNTIME-NO-PQ", ("dotnet", "10.0.100"): "RUNTIME-PQ-CAPABLE"})
        self.assertEqual(runtimes(scan("global.json", '{"sdk": {"version": "8.0.100"}}')),
                         {("dotnet", "8"): "RUNTIME-NO-PQ"})

    def test_minimum_is_stated(self):
        f = scan(".java-version", "17")[0]
        self.assertEqual(f.status, QUANTUM_VULNERABLE)
        self.assertEqual(f.extra["min_version"], "24")
        self.assertIn(">= 24", f.title)


class Dockerfiles(unittest.TestCase):
    def test_runtime_and_openssl_images(self):
        text = ("ARG NODE=20\nARG REG\nFROM node:${NODE}-alpine AS build\n"
                "FROM --platform=linux/amd64 golang:1.24-bookworm\n"
                "FROM docker.io/library/debian:trixie-slim\nFROM eclipse-temurin:21-jre\nFROM ${REG}/app:latest\n")
        fs = scan("Dockerfile", text)
        got = sorted((f.rule_id, f.line) for f in fs)
        self.assertEqual(got, [("IMAGE-OPENSSL-NO-PQ", 4), ("IMAGE-OPENSSL-PQ-CAPABLE", 5),
                               ("IMAGE-RUNTIME-NO-PQ", 3), ("IMAGE-RUNTIME-NO-PQ", 6), ("IMAGE-RUNTIME-PQ-CAPABLE", 4)])
        node = next(f for f in fs if f.line == 3)
        self.assertEqual((node.extra["runtime"], node.extra["version"]), ("node", "20"), "ARG default resolved")
        ssl = next(f for f in fs if f.rule_id == "IMAGE-OPENSSL-NO-PQ")
        self.assertTrue(ssl.extra["approximate"])
        self.assertIn("openssl version", ssl.evidence)


if __name__ == "__main__":
    unittest.main()
