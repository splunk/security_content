import json
import re
import sys
import tarfile
from collections import Counter
from pathlib import PurePosixPath


ES_APP_NAMES = {
    "splunkenterprisesecuritysuite",
    "splunkenterprisesecurityinstaller",
    "sa-auditanddataprotection",
    "sa-endpointprotection",
    "sa-identitymanagement",
    "sa-threatintelligence",
}
PRIVATE_KEY = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
SPLUNKBASE_LOG_FIELD = re.compile(
    rb"\bsplunkbase[-_](username|password|token)\s*[:=][ \t]*([^\r\n]+)",
    re.IGNORECASE,
)
SETTING = re.compile(
    rb"^[ \t]*(password|passwd|binddnpassword|sslpassword|pass4symmkey|"
    rb"token|hec_token|splunkbase_password|splunkbase_username|sessionid)"
    rb"[ \t]*[=:][ \t]*(.+?)[ \t]*$",
    re.IGNORECASE,
)
SECRET_LABELS = {
    b"splunkbase_password": "explicit_splunkbase_password",
    b"splunkbase_username": "explicit_splunkbase_username",
    b"sessionid": "sessionid_setting",
    b"password": "password_setting",
    b"passwd": "password_setting",
    b"binddnpassword": "password_setting",
    b"sslpassword": "password_setting",
    b"pass4symmkey": "symmetric_key_setting",
    b"token": "token_setting",
    b"hec_token": "token_setting",
}
CONFIG_EXTENSIONS = {".conf", ".json", ".ini", ".yaml", ".yml", ".xml"}
KEY_EXTENSIONS = {".pem", ".key", ".p12", ".pfx", ".jks"}
REDACTIONS = {b"", b"none", b"null", b"[redacted]", b"<redacted>"}


def scan_file(archive, member, path):
    findings = set()
    config = path.parts[0] == "etc" and path.suffix.lower() in CONFIG_EXTENSIONS
    key_material = path.suffix.lower() in KEY_EXTENSIONS
    splunk_log = path.parts[:3] == ("var", "log", "splunk") and path.suffix == ".log"
    if not (config or key_material or splunk_log):
        return findings
    with archive.extractfile(member) as data:
        for line in iter(lambda: data.readline(128 * 1024), b""):
            if PRIVATE_KEY.search(line):
                findings.add("pem_private_key")
            log_field = SPLUNKBASE_LOG_FIELD.search(line) if splunk_log else None
            if log_field:
                value = log_field[2].strip().strip(b"\"'")
                if value.lower() not in REDACTIONS and value.strip(b"*"):
                    findings.add(f"splunk_log_with_splunkbase_{log_field[1].decode('ascii').lower()}_field")
            match = SETTING.match(line.rstrip(b"\r\n")) if config else None
            if match:
                value = match[2].strip().strip(b"\"'")
                if value.lower() in REDACTIONS or value.strip(b"*") == b"":
                    continue
                label = SECRET_LABELS[match[1].lower()]
                findings.add(label)
                if label in {"password_setting", "symmetric_key_setting"} and value.startswith(b"$"):
                    findings.add("password_or_key_setting_with_dollar_prefix")
                if label == "token_setting" and path.name == "inputs.conf":
                    findings.add("inputs_conf_token_setting")
    return findings


def inspect(filename):
    summary = Counter()
    runtime_bytes = Counter()
    apps = set()
    es_candidates = set()
    with tarfile.open(filename, mode="r|*") as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or not path.parts:
                summary["unexpected_tar_paths"] += 1
                continue
            parts = path.parts
            if parts[0] not in {"etc", "var"}:
                summary["unexpected_top_level_paths"] += 1
                continue
            if len(parts) >= 3 and parts[:2] == ("etc", "apps"):
                app = parts[2].lower()
                apps.add(app)
                if app in ES_APP_NAMES or (app.startswith("da-ess-") and app != "da-ess-contentupdate"):
                    es_candidates.add(app)
            if member.issym() or member.islnk():
                summary["link_entries"] += 1
            if not member.isfile():
                continue
            section = parts[0]
            summary[f"regular_files_{section}"] += 1
            runtime_bytes[section] += member.size
            if section == "var" and len(parts) > 1:
                group = parts[1] if parts[1] in {"log", "lib", "run", "spool"} else "other"
                summary[f"regular_files_var_{group}"] += 1
            if path == PurePosixPath("etc/auth/splunk.secret") and member.size:
                summary["splunk_encryption_key_file"] += 1
            if path == PurePosixPath("etc/passwd") and member.size:
                summary["splunk_local_account_file"] += 1
            if path.name == "passwords.conf" and section == "etc" and member.size:
                summary["passwords_conf_files"] += 1
            summary.update(scan_file(archive, member, path))
    summary["installed_app_directories"] = len(apps)
    summary["known_or_named_es_component_directories"] = len(es_candidates)
    summary["escu_app_directories"] = int("da-ess-contentupdate" in apps)
    return {"counts": dict(sorted(summary.items())), "uncompressed_bytes": dict(sorted(runtime_bytes.items()))}


if __name__ == "__main__":
    try:
        print(json.dumps(inspect(sys.argv[1]), indent=2))
    except (OSError, tarfile.TarError):
        raise SystemExit("Snapshot could not be read as a tar archive") from None
