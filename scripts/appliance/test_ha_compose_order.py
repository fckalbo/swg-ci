from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_recover_and_record_match_deploy_order() -> None:
    deploy = (ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8")
    lib = (ROOT / "scripts/appliance/ha-compose-lib.sh").read_text(encoding="utf-8")
    assert "docker-compose.lab-appliance.yml" in deploy
    assert lib.index("docker-compose.stabilization.yml") < lib.index("compose/archive/docker-compose.ha-data.yml")
    assert lib.index("compose/archive/docker-compose.ha-data.yml") < lib.index("docker-compose.lab-appliance.yml")


def test_forcecommand_allows_compose_config() -> None:
    text = (ROOT / "scripts/ops/ssh-appliance-force-command.sh").read_text(encoding="utf-8")
    assert "config" in text
    assert "exec" in text  # still denied as docker verb
