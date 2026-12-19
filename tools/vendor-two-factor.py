#!/usr/bin/env python3
"""Package the exact published upstream archive, verify digest, apply reviewed local adaptations."""
import hashlib, io, urllib.request, zipfile
from pathlib import PurePosixPath

URL = "https://github.com/WordPress/two-factor/releases/download/0.17.0/two-factor.zip"
SHA256 = "59d7c75f57966b93cc59657a0c14d58f247ba6f350b081c8602b3cacdc51e473"
PREFIX = "lnkta-security-guard/vendor/two-factor/"

def replace_once(data, old, new):
    if data.count(old) != 1:
        raise SystemExit("Unexpected upstream source; refusing to build")
    return data.replace(old, new, 1)

def adapt(path, data):
    if path == "providers/class-two-factor-totp.php":
        text = data.decode("utf-8")
        text = replace_once(text,
            "return (string) get_user_meta( $user_id, self::SECRET_META_KEY, true );",
            "return LNKTA_Guard_2FA::open( $user_id, get_user_meta( $user_id, self::SECRET_META_KEY, true ) );")
        text = replace_once(text,
            "return update_user_meta( $user_id, self::SECRET_META_KEY, $key );",
            "$sealed = LNKTA_Guard_2FA::seal( $user_id, $key );\n\t\treturn false !== $sealed && update_user_meta( $user_id, self::SECRET_META_KEY, $sealed );")
        text = replace_once(text,
            "update_user_meta( $user->ID, self::LAST_SUCCESSFUL_LOGIN_META_KEY, $valid_timestamp );\n\n\t\treturn true;",
            "if ( ! LNKTA_Guard_2FA::claim_tick( $user->ID, $valid_timestamp ) ) { return false; }\n\t\tupdate_user_meta( $user->ID, self::LAST_SUCCESSFUL_LOGIN_META_KEY, $valid_timestamp );\n\t\treturn true;")
        return text.encode("utf-8")
    if path == "providers/class-two-factor-backup-codes.php":
        text = data.decode("utf-8")
        text = replace_once(text,
            "$this->delete_code( $user, $code_hashed );\n\t\t\t\t\treturn true;",
            "$previous = $backup_codes;\n\t\t\t\t\tunset( $backup_codes[ $code_index ] );\n\t\t\t\t\treturn (bool) update_user_meta( $user->ID, self::BACKUP_CODES_META_KEY, array_values( $backup_codes ), $previous );")
        return text.encode("utf-8")
    return data

def include_engine(out):
    request = urllib.request.Request(URL, headers={"User-Agent":"LNKTA-Security-Guard-build"})
    with urllib.request.urlopen(request, timeout=30) as response:
        raw = response.read(2_000_001)
    if len(raw)>2_000_000 or hashlib.sha256(raw).hexdigest()!=SHA256:
        raise SystemExit("Two Factor release integrity verification failed")
    required = {"two-factor.php", "class-two-factor-core.php", "providers/class-two-factor-totp.php",
                "providers/class-two-factor-backup-codes.php", "includes/qrcode-generator/qrcode.js", "LICENSE.md"}
    seen = set()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        if sum(i.file_size for i in archive.infolist())>10_000_000:
            raise SystemExit("Upstream archive size exceeded")
        for entry in archive.infolist():
            if entry.is_dir(): continue
            p=PurePosixPath(entry.filename)
            if p.is_absolute() or ".." in p.parts or "\\" in entry.filename or p.parts[0]!="two-factor" or len(p.parts)<2:
                raise SystemExit("Unexpected upstream archive path")
            if (entry.external_attr >> 16) & 0o170000 == 0o120000:
                raise SystemExit("Upstream archive contains symbolic link")
            name="/".join(p.parts[1:])
            if name in seen: raise SystemExit("Duplicate upstream archive entry")
            seen.add(name)
            out.writestr(PREFIX+name, adapt(name, archive.read(entry)))
    if not required.issubset(seen):
        raise SystemExit("Upstream release missing required assets")
