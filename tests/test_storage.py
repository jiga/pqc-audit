"""Storage sized for classical keys and signatures (ANY-PQ-STORAGE).

A column or wire field declared for an Ed25519 or P-256 key rejects or truncates an ML-DSA-65 one (1,952 bytes, 2,604
base64 characters). The rule reads schemas, migrations, ORM models and nanopb options; migrations are history, so the
schema as it stands is resolved across files before anything is reported.
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import date

from helpers import AS_OF, cli

from pqcaudit import playbooks
from pqcaudit.model import INFO
from pqcaudit.risk import OWNER_ROLE, score_finding
from pqcaudit.scanners import scan_repo
from pqcaudit.scanners.storage import column_kind, declarations, need, resolve

RULE = "ANY-PQ-STORAGE"


def found(files):
    """{path: text} -> [(path, column, capacity, unit)] for the columns resolve() reports."""
    decls = [d for rel, text in files.items() for d in declarations(text, rel)]
    return sorted((f.path, f.extra["column"], f.extra["capacity"], f.extra["unit"]) for f in resolve(decls))


def one(text, path):
    return found({path: text})


class Names(unittest.TestCase):
    def test_key_and_signature_columns(self):
        for name, kind in [("public_key", "public key"), ("publicKey", "public key"), ("PUBLIC_KEY", "public key"),
                           ("attestation_public_key", "public key"), ("SSHPublicKey", "public key"),
                           ("pubkey", "public key"), ("verifying_key", "public key"), ("verify_key", "public key"),
                           ("public_key_pem", "public key"), ("publicKeyB64", "public key"),
                           ("signature", "signature"), ("ed25519_sig", "signature"), ("sig_bytes", "signature")]:
            self.assertEqual(column_kind(name)[0], kind, name)

    def test_lookalikes_are_not_keys(self):
        for name in ("public_key_fingerprint", "public_key_hash", "public_key_id", "signature_algorithm",
                     "signing_key_id", "private_key", "key", "api_key", "signature_count", "signed_at"):
            self.assertIsNone(column_kind(name)[0], name)

    def test_hex_names(self):
        self.assertEqual(column_kind("public_key_hex"), ("public key", True))

    def test_thresholds(self):
        self.assertEqual(need("public key", "bytes", False), 1952)
        self.assertEqual(need("public key", "characters", False), 2604)
        self.assertEqual(need("public key", "characters", True), 3904)
        self.assertEqual(need("signature", "bytes", False), 3309)
        self.assertEqual(need("signature", "characters", False), 4412)
        self.assertEqual(need("signature", "characters", True), 6618)
        self.assertEqual(need("public key", "characters", False, 2592), 3456)     # ML-DSA-87


class Forms(unittest.TestCase):
    """Each declaration form: too small fires, big enough or unbounded stays quiet."""

    def test_sql(self):
        ddl = ("CREATE TABLE devices (\n  id bigint,\n  public_key character varying(255) NOT NULL,\n"
               "  `ed25519_signature` BINARY(64),\n  [verify_key] [nvarchar](88)\n);\n")
        self.assertEqual(one(ddl, "db/structure.sql"), [
            ("db/structure.sql", "ed25519_signature", 64, "bytes"),
            ("db/structure.sql", "public_key", 255, "characters"),
            ("db/structure.sql", "verify_key", 88, "characters")])

    def test_sql_big_enough_or_unbounded(self):
        ddl = ("CREATE TABLE d (public_key varchar(2604), pub_key_hex varchar(3904), verify_key VARBINARY(1952),\n"
               "  signing_public_key text, verifying_key bytea, x509_signature BLOB);\n")
        self.assertEqual(one(ddl, "schema.sql"), [])

    def test_exact_threshold(self):
        self.assertEqual(one("CREATE TABLE d (public_key varchar(2603));", "schema.sql"),
                         [("schema.sql", "public_key", 2603, "characters")])
        self.assertEqual(one("CREATE TABLE d (public_key_hex char(3903));", "schema.sql"),
                         [("schema.sql", "public_key_hex", 3903, "characters")])

    def test_sql_inside_a_migration_string(self):
        py = 'op.execute("ALTER TABLE devices ADD COLUMN public_key VARCHAR(128)")\n'
        self.assertEqual(one(py, "app/patch.py"), [("app/patch.py", "public_key", 128, "characters")])

    def test_liquibase(self):
        xml = ('<changeSet id="1" author="x">\n  <createTable tableName="KEYS">\n'
               '    <column name="PUBLIC_KEY" type="VARCHAR(2048)"/>\n  </createTable>\n</changeSet>\n')
        self.assertEqual(one(xml, "src/main/resources/changelog-1.0.xml"),
                         [("src/main/resources/changelog-1.0.xml", "PUBLIC_KEY", 2048, "characters")])

    def test_rails(self):
        rb = ('create_table "devices" do |t|\n  t.string "public_key", limit: 64\n  t.binary "signature", limit: 64\n'
              '  t.string "verify_key"\nend\n')
        self.assertEqual(one(rb, "db/schema.rb"), [("db/schema.rb", "public_key", 64, "characters"),
                                                   ("db/schema.rb", "signature", 64, "bytes")])
        mig = "class AddKey < ActiveRecord::Migration[7.1]\n  def change\n" \
              "    add_column :devices, :public_key, :string, limit: 88\n  end\nend\n"
        self.assertEqual(one(mig, "db/migrate/20240101_add_key.rb"),
                         [("db/migrate/20240101_add_key.rb", "public_key", 88, "characters")])

    def test_django(self):
        py = ("class Device(models.Model):\n    public_key = models.CharField(max_length=88)\n"
              "    signature = models.BinaryField(max_length=64)\n    verify_key = models.TextField()\n")
        self.assertEqual(one(py, "devices/models.py"), [("devices/models.py", "public_key", 88, "characters"),
                                                        ("devices/models.py", "signature", 64, "bytes")])
        mig = ("operations = [\n    migrations.AddField(\n        model_name='device',\n        name='public_key',\n"
               "        field=models.CharField(max_length=128),\n    ),\n]\n")
        self.assertEqual(one(mig, "devices/migrations/0002_key.py"),
                         [("devices/migrations/0002_key.py", "public_key", 128, "characters")])

    def test_sqlalchemy_and_alembic(self):
        py = ("class D(Base):\n    public_key = Column(String(64))\n"
              "    pk = sa.Column(\"pub_key_hex\", sa.String(length=128))\n"
              "    verify_key: Mapped[bytes] = mapped_column(LargeBinary)\n")
        self.assertEqual(one(py, "app/orm.py"), [("app/orm.py", "pub_key_hex", 128, "characters"),
                                                 ("app/orm.py", "public_key", 64, "characters")])
        mig = 'def upgrade():\n    op.alter_column("devices", "public_key", type_=sa.String(255))\n'
        self.assertEqual(one(mig, "alembic/versions/0003_key.py"),
                         [("alembic/versions/0003_key.py", "public_key", 255, "characters")])

    def test_default_string_lengths(self):
        cases = {
            "database/migrations/2024_create.php": "public function up() {\n  $table->string('public_key');\n}\n",
            "migrations/20240101_create.js": "exports.up = (knex) => knex.schema.createTable('d', (t) => {\n"
                                             "  t.string('public_key');\n});\n",
            "models/device.js": "Device.init({ publicKey: DataTypes.STRING }, { sequelize });\n",
            "priv/repo/migrations/20240101_create.exs": "def change do\n  create table(:devices) do\n"
                                                        "    add :public_key, :string\n  end\nend\n",
        }
        for path, text in cases.items():
            self.assertEqual(one(text, path), [(path, "public_key" if "Key" not in text else "publicKey", 255,
                                                "characters")], path)

    def test_prisma(self):
        mysql = ('datasource db {\n  provider = "mysql"\n}\nmodel Device {\n  publicKey String\n'
                 '  sig Bytes @db.VarBinary(64)\n  verifyKey String @db.Text\n}\n')
        self.assertEqual(one(mysql, "prisma/schema.prisma"), [("prisma/schema.prisma", "publicKey", 191, "characters"),
                                                              ("prisma/schema.prisma", "sig", 64, "bytes")])
        pg = mysql.replace('"mysql"', '"postgresql"')
        self.assertEqual(one(pg, "prisma/schema.prisma"), [("prisma/schema.prisma", "sig", 64, "bytes")])

    def test_gorm(self):
        go = ('type Device struct {\n  PublicKey []byte `gorm:"size:32"`\n'
              '  Sig string `gorm:"type:varchar(88)"` // ed25519\n}\n')
        self.assertEqual(one(go, "models/device.go"), [("models/device.go", "PublicKey", 32, "bytes"),
                                                       ("models/device.go", "Sig", 88, "characters")])

    def test_annotations(self):
        java = ('@Entity\nclass Device {\n  @Column(name = "PUBLIC_KEY", length = 2048)\n  private String pk;\n'
                '  @Column(length = 64)\n  private byte[] verifyingKey;\n}\n')
        self.assertEqual(one(java, "src/main/java/Device.java"), [
            ("src/main/java/Device.java", "PUBLIC_KEY", 2048, "characters"),
            ("src/main/java/Device.java", "verifyingKey", 64, "bytes")])
        ts = ('@Entity()\nexport class Device {\n  @Column({ length: 88 })\n  publicKey!: string;\n'
              '  @Column("varbinary", { length: 64 })\n  signature: Buffer; // ed25519\n}\n')
        self.assertEqual(one(ts, "src/entity/Device.ts"), [("src/entity/Device.ts", "publicKey", 88, "characters"),
                                                           ("src/entity/Device.ts", "signature", 64, "bytes")])
        cs = ('public class Device {\n  [MaxLength(88)]\n  public string PublicKey { get; set; }\n'
              '  [Column(TypeName = "varbinary(64)")]\n  public byte[] Signature { get; set; } // ECDSA\n}\n'
              'b.Property(d => d.VerifyKey).HasMaxLength(44);\n')
        self.assertEqual(one(cs, "Models/Device.cs"), [("Models/Device.cs", "PublicKey", 88, "characters"),
                                                       ("Models/Device.cs", "Signature", 64, "bytes"),
                                                       ("Models/Device.cs", "VerifyKey", 44, "characters")])

    def test_nanopb(self):
        proto = ('message Device {\n  bytes public_key = 1 [(nanopb).max_size = 32];\n'
                 '  string signature = 2 [(nanopb).max_size = 129]; // ECDSA\n  bytes verify_key = 3;\n}\n')
        self.assertEqual(one(proto, "proto/device.proto"), [("proto/device.proto", "public_key", 32, "bytes"),
                                                            ("proto/device.proto", "signature", 128, "characters")])
        self.assertEqual(one("Device.public_key max_size:65\n", "proto/device.options"),
                         [("proto/device.options", "public_key", 65, "bytes")])


class Quiet(unittest.TestCase):
    def test_signature_without_an_asymmetric_hint(self):
        # a webhook HMAC or a forum signature is not a post-quantum migration problem
        self.assertEqual(one("CREATE TABLE hooks (id int, signature varchar(64));", "db/hooks.sql"), [])
        self.assertEqual(one("CREATE TABLE users (bio text, signature varchar(255));", "db/users.sql"), [])

    def test_fingerprints_ids_and_algorithms(self):
        ddl = ("CREATE TABLE k (public_key_fingerprint varchar(64), public_key_hash char(64), "
               "public_key_id varchar(36), signature_algorithm varchar(32), api_key varchar(40));")
        self.assertEqual(one(ddl, "schema.sql"), [])

    def test_comments(self):
        sql = ("-- public_key varchar(64)\n/*\n  public_key varchar(64)\n*/\n"
               "CREATE TABLE d (id int, -- was public_key varchar(64)\n  name text);\n")
        self.assertEqual(one(sql, "schema.sql"), [])
        self.assertEqual(one('# t.string "public_key", limit: 64\n', "db/schema.rb"), [])
        self.assertEqual(one("<!-- <column name=\"PUBLIC_KEY\" type=\"VARCHAR(64)\"/> -->\n", "changelog.xml"), [])

    def test_prose_is_not_ddl(self):
        rb = "it 'returns a private signature JSON version of the account' do # ed25519\n"
        self.assertEqual(declarations(rb, "spec/requests/accounts_spec.rb"), [])
        py = '"""Store the public_key text in the vault."""\n'
        self.assertEqual(declarations(py, "app/vault.py"), [])

    def test_unsized_and_unrelated_files(self):
        self.assertEqual(one('t.string "public_key"\n', "db/schema.rb"), [])
        self.assertEqual(one("public_key varchar(64)\n", "README.md"), [])
        self.assertEqual(one("uint8_t public_key[32];\n", "src/key.c"), [])     # typed to its algorithm

    def test_down_migrations_and_rollback(self):
        php = ("public function up() {\n  $table->text('public_key');\n}\n"
               "public function down() {\n  $table->string('public_key', 10);\n}\n")
        self.assertEqual(one(php, "database/migrations/2024_01_01_widen.php"), [])
        xml = ('<changeSet id="2" author="x">\n  <modifyDataType tableName="K" columnName="PUBLIC_KEY" '
               'newDataType="TEXT"/>\n  <rollback>\n    <modifyDataType tableName="K" columnName="PUBLIC_KEY" '
               'newDataType="VARCHAR(255)"/>\n  </rollback>\n</changeSet>\n')
        self.assertEqual(one(xml, "db/changelog/changelog-2.xml"), [])

    def test_regexes_stay_linear(self):
        long_lines = ["public_key varchar(" + "(" * 1990 + "\n", "@Column(length = 64)\n" + "a" * 200000 + "\n",
                      "public_key " * 180 + "\n", "t.string 'public_key', " + "x" * 1990 + "\n",
                      ("signature = models.CharField(" + "a=1," * 450) + "\n"]
        t = time.perf_counter()
        for body in long_lines:
            for path in ("db/schema.sql", "Device.java", "db/schema.rb", "app/models.py", "src/a.ts"):
                declarations(body * 20, path)
        self.assertLess(time.perf_counter() - t, 2.0)


class History(unittest.TestCase):
    def test_widened_later(self):
        files = {"db/migration/V1__init.sql": "CREATE TABLE d (public_key varchar(255));",
                 "db/migration/V2__widen.sql": "ALTER TABLE d ALTER COLUMN public_key TYPE text;"}
        self.assertEqual(found(files), [])

    def test_natural_order(self):
        files = {"db/migration/V2__init.sql": "CREATE TABLE d (public_key varchar(255));",
                 "db/migration/V10__widen.sql": "ALTER TABLE d ALTER COLUMN public_key TYPE text;"}
        self.assertEqual(found(files), [], "V10 comes after V2")
        files = {"src/changelog-1.9.1.xml": '<column name="PUBLIC_KEY" type="VARCHAR(255)"/>',
                 "src/changelog-10.0.0.xml": '<modifyDataType columnName="PUBLIC_KEY" newDataType="VARCHAR(4000)"/>'}
        self.assertEqual(found(files), [], "10.0.0 comes after 1.9.1")

    def test_narrowed_later_fires_at_the_last_migration(self):
        files = {"db/migration/V1__init.sql": "CREATE TABLE d (public_key text);",
                 "db/migration/V2__narrow.sql": "ALTER TABLE d ALTER COLUMN public_key TYPE varchar(64);"}
        self.assertEqual(found(files), [("db/migration/V2__narrow.sql", "public_key", 64, "characters")])

    def test_dropped_later(self):
        files = {"db/migrate/001_add.rb": "add_column :devices, :public_key, :string, limit: 64\n",
                 "db/migrate/002_drop.rb": "remove_column :devices, :public_key\n"}
        self.assertEqual(found(files), [])

    def test_current_state_wins_over_history(self):
        files = {"db/migration/V9__widen.sql": "ALTER TABLE d ALTER COLUMN public_key TYPE text;",
                 "db/schema.sql": "CREATE TABLE d (public_key varchar(255));"}
        self.assertEqual(found(files), [("db/schema.sql", "public_key", 255, "characters")])
        files = {"db/migrate/001_add.rb": "add_column :devices, :public_key, :string, limit: 64\n",
                 "db/schema.rb": 't.text "public_key"\n'}
        self.assertEqual(found(files), [])

    def test_test_schemas_do_not_decide_for_the_application(self):
        files = {"db/migration/V1__init.sql": "CREATE TABLE d (public_key varchar(255));",
                 "tests/fixtures/schema.sql": "CREATE TABLE d (public_key text);"}
        self.assertEqual(found(files), [("db/migration/V1__init.sql", "public_key", 255, "characters")])

    def test_signature_context_from_any_declaration(self):
        files = {"db/migration/V1__init.sql": "CREATE TABLE d (signature varchar(64)); -- Ed25519",
                 "db/migration/V2__alter.sql": "ALTER TABLE d ALTER COLUMN signature TYPE varchar(88);"}
        self.assertEqual(found(files), [("db/migration/V2__alter.sql", "signature", 88, "characters")])


SCHEMA = ("CREATE TABLE terminals (\n  id bigint PRIMARY KEY,\n  attestation_public_key varchar(128) NOT NULL,\n"
          "  ed25519_signature varchar(88),\n  public_key_fingerprint varchar(64)\n);\n")
CRYPTO = ("from cryptography.hazmat.primitives.asymmetric import ed25519\n"
          "key = ed25519.Ed25519PrivateKey.generate()\n")


class Scoring(unittest.TestCase):
    ATTRS = dict(exposure="unknown", criticality="unknown", data_secrecy_years=25, asset_lifetime_years=5,
                 regulatory=["commercial"])

    def finding(self, path="db/schema.sql"):
        (f,) = [f for f in resolve(declarations(SCHEMA, path)) if f.extra["column"] == "attestation_public_key"]
        return f

    def test_info_status_but_active_at_p3(self):
        f = self.finding()
        self.assertEqual((f.rule_id, f.status, f.remediation, f.confidence), (RULE, INFO, "pq-storage", "high"))
        self.assertIn("2,604 in base64", f.evidence)
        self.assertIn("ML-DSA-87, for CNSA 2.0: 3,456", f.evidence)
        for profile in ("cnsa2", "nist", "eo14412"):
            r = score_finding(f, self.ATTRS, profile, date.fromisoformat(AS_OF), 2030)
            self.assertEqual((r["active"], r["tier"], r["hndl"]), (True, "P3", False), profile)
            self.assertEqual(r["deadline"], "2030-12-31")
            self.assertTrue(any("widen it before the post-quantum change" in w for w in r["rationale"]))

    def test_never_above_p2(self):
        attrs = dict(self.ATTRS, exposure="internet", criticality="mission-critical", regulatory=["nss"])
        r = score_finding(self.finding(), attrs, "cnsa2", date(2030, 6, 1), 2030)
        self.assertIn(r["tier"], ("P2", "P3"))

    def test_test_paths_and_triage_are_inactive(self):
        r = score_finding(self.finding("tests/fixtures/schema.sql"), self.ATTRS, "cnsa2", date.fromisoformat(AS_OF),
                          2030)
        self.assertFalse(r["active"])
        r = score_finding(self.finding(), self.ATTRS, "cnsa2", date.fromisoformat(AS_OF), 2030,
                          triage="false_positive")
        self.assertFalse(r["active"])

    def test_playbook_and_owner(self):
        pb = playbooks.get("pq-storage")
        self.assertEqual(pb["action"], 5)
        self.assertEqual(pb["short"], "Widen key/signature storage")
        self.assertIn("sql", pb["snippets"])
        self.assertIn("pq-storage", OWNER_ROLE)


class Pipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pqc-test-")
        self.repo = os.path.join(self.tmp, "repo")
        self.write("app/sign.py", CRYPTO)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, rel, body):
        os.makedirs(os.path.join(self.repo, os.path.dirname(rel)), exist_ok=True)
        with open(os.path.join(self.repo, rel), "w", encoding="utf-8") as fh:
            fh.write(body)

    def run_all(self, name):
        out = os.path.join(self.tmp, name)
        rc, log = cli("all", self.repo, "--as-of", AS_OF, "--out", out)
        self.assertEqual(rc, 0, log)
        with open(os.path.join(out, "scored.json"), encoding="utf-8") as fh:
            return out, json.load(fh)

    def read(self, out, name):
        with open(os.path.join(out, name), encoding="utf-8") as fh:
            return fh.read()

    def test_scan_repo(self):
        self.write("db/schema.sql", SCHEMA)
        got = [(f["path"], f["extra"]["column"]) for f in scan_repo(self.repo)["findings"] if f["rule_id"] == RULE]
        self.assertEqual(got, [("db/schema.sql", "attestation_public_key"), ("db/schema.sql", "ed25519_signature")])

    def test_one_issue_outside_cbom_and_readiness(self):
        _, before = self.run_all("before")
        self.write("db/schema.sql", SCHEMA)
        out, after = self.run_all("after")
        issues = [i for i in after["issues"] if i["rule_id"] == RULE]
        self.assertEqual(len(issues), 1)
        (i,) = issues
        self.assertEqual((i["remediation"], i["tier"], i["context"]["hndl"]), ("pq-storage", "P3", False))
        self.assertIn("2 locations", i["title"])
        self.assertEqual(after["summary"]["readiness"], before["summary"]["readiness"])
        for a, v in after["summary"]["readiness_by_action"].items():       # its issue counts under action 5
            self.assertEqual(v["readiness"], before["summary"]["readiness_by_action"][a]["readiness"], a)
            self.assertEqual(v["usages"], before["summary"]["readiness_by_action"][a]["usages"], a)
        self.assertEqual(after["summary"]["findings_info"], before["summary"]["findings_info"])
        cbom = json.loads(self.read(out, "cbom.cdx.json"))
        self.assertNotIn("key/signature storage", json.dumps(cbom))
        eng = self.read(out, "engineering.html")
        self.assertIn("Widen storage sized for classical keys and signatures", eng)
        appendix = eng.split("Inventory only (no action by itself)")[-1] if "Inventory only" in eng else ""
        self.assertNotIn("Storage sized for classical keys", appendix)
        self.assertIn("ALTER TABLE devices ALTER COLUMN public_key TYPE text", self.read(out, "PQC_REMEDIATION_PLAN.md"))
        sarif = json.loads(self.read(out, "findings.sarif"))
        self.assertIn(RULE, {r["ruleId"] for r in sarif["runs"][0]["results"]})


if __name__ == "__main__":
    unittest.main()
