import os
import structlog

log = structlog.get_logger()

SENSOR_CONTAINER_NAME = os.getenv("SENSOR_CONTAINER_NAME", "netshield-sensor")
DOCKER_HOST = os.getenv("DOCKER_HOST", "tcp://docker-proxy:2375")


def _get_client():
    try:
        import docker
        try:
            client = docker.DockerClient(base_url=DOCKER_HOST, timeout=10)
            client.ping()
            return client
        except Exception:
            client = docker.from_env()
            client.ping()
            return client
    except Exception as e:
        raise RuntimeError(f"Docker socket unavailable: {e}")


def exec_in_sensor(command: list, timeout_sec: int = 60) -> str:
    try:
        client = _get_client()
        container = client.containers.get(SENSOR_CONTAINER_NAME)
        result = container.exec_run(command, demux=False)
        output = result.output
        return output.decode("utf-8", errors="replace") if output else ""
    except Exception as e:
        raise RuntimeError(f"Sensor exec failed: {e}")


def on_demand_quick_scan(ip):        return exec_in_sensor(["nmap", "-F", "-Pn", "-T4", ip])
def on_demand_port_scan(ip):         return exec_in_sensor(["nmap", "-sT", "-sV", "-Pn", "--open", "-T4", ip])
def on_demand_ping(ip):              return exec_in_sensor(["ping", "-c", "3", "-W", "2", ip])
def on_demand_traceroute(ip):        return exec_in_sensor(["traceroute", "-m", "15", ip])
def on_demand_dns_lookup(ip):        return exec_in_sensor(["nmap", "-sL", "-n", ip])
def on_demand_banner_grab(ip, port): return exec_in_sensor(["bash", "-c", f"echo '' | nc -w 3 {ip} {port}"])


def sensor_health() -> dict:
    try:
        client = _get_client()
        container = client.containers.get(SENSOR_CONTAINER_NAME)
        tools = {}
        for t in ["suricata", "tshark"]:
            try:
                # pgrep -x matches exact name — Suricata may run as "Suricata-Main"
                # so use pgrep -i (case-insensitive) instead
                result = container.exec_run(["pgrep", "-i", t], demux=False)
                output = result.output.decode("utf-8", errors="replace").strip() if result.output else ""
                if output:
                    tools[t] = "running"
                else:
                    # fallback: check via ps
                    result2 = container.exec_run(["sh", "-c", f"ps aux | grep -i {t} | grep -v grep"], demux=False)
                    out2 = result2.output.decode("utf-8", errors="replace").strip() if result2.output else ""
                    tools[t] = "running" if out2 else "stopped"
            except Exception:
                tools[t] = "unknown"
        try:
            result = container.exec_run(["which", "zeek"], demux=False)
            output = result.output.decode().strip() if result.output else ""
            tools["zeek"] = "not installed" if not output else "running"
        except Exception:
            tools["zeek"] = "not installed"
        return {"container": container.status, "tools": tools, "error": None}
    except Exception as e:
        return {"container": "error", "tools": {}, "error": str(e)}
