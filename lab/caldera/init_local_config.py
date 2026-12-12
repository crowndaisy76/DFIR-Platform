"""Generate fresh local-only MITRE Caldera v5 secrets into gitignored .env and conf/local.yml."""
from __future__ import annotations

import argparse
from pathlib import Path
import secrets

CALDERA_DIR = Path(__file__).resolve().parent
ENV_PATH = CALDERA_DIR / ".env"
LOCAL_YML = CALDERA_DIR / "conf" / "local.yml"
TEMPLATE_YML = CALDERA_DIR / "conf" / "local.yml.example"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true", help="Regenerate existing local secrets")
    args = parser.parse_args(argv)

    if not args.force and ENV_PATH.is_file() and LOCAL_YML.is_file():
        print("CALDERA_CONFIG_EXISTS (pass --force to rotate)")
        return 0

    red_key = secrets.token_urlsafe(32)
    blue_key = secrets.token_urlsafe(32)
    red_pw = secrets.token_urlsafe(18)
    blue_pw = secrets.token_urlsafe(18)
    ssh_pw = secrets.token_urlsafe(18)
    crypt_salt = secrets.token_urlsafe(32)
    enc_key = secrets.token_urlsafe(32)

    env_text = (
        "# Generated locally by init_local_config.py (gitignored)\n"
        "CALDERA_URL=http://127.0.0.1:8888\n"
        f"CALDERA_API_KEY={red_key}\n"
        f"CALDERA_API_KEY_BLUE={blue_key}\n"
        "CALDERA_RED_USER=red\n"
        f"CALDERA_RED_PASSWORD={red_pw}\n"
        "CALDERA_BLUE_USER=blue\n"
        f"CALDERA_BLUE_PASSWORD={blue_pw}\n"
    )
    ENV_PATH.write_text(env_text, encoding="utf-8", newline="\n")

    yml_text = TEMPLATE_YML.read_text(encoding="utf-8")
    replacements = {
        "REPLACE_WITH_RED_API_KEY": red_key,
        "REPLACE_WITH_BLUE_API_KEY": blue_key,
        "REPLACE_WITH_RED_PASSWORD": red_pw,
        "REPLACE_WITH_BLUE_PASSWORD": blue_pw,
        "REPLACE_WITH_SSH_PASSWORD": ssh_pw,
        "REPLACE_WITH_CRYPT_SALT": crypt_salt,
        "REPLACE_WITH_ENCRYPTION_KEY": enc_key,
    }
    for k, v in replacements.items():
        yml_text = yml_text.replace(k, v)
    LOCAL_YML.parent.mkdir(parents=True, exist_ok=True)
    LOCAL_YML.write_text(yml_text, encoding="utf-8", newline="\n")

    print(f"CALDERA_CONFIG_GENERATED env={ENV_PATH} local_yml={LOCAL_YML}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
