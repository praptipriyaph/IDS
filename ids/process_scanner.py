"""
Process scanner using psutil.
"""
import psutil
import time


def scan_processes(limit=20) -> dict:
    """Return summary of current processes and resource usage."""
    procs = []
    total_cpu = psutil.cpu_percent(interval=0.5)
    total_mem = psutil.virtual_memory().percent
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
        info = p.info
        procs.append(info)
    # sort by cpu
    top = sorted(procs, key=lambda x: x.get("cpu_percent", 0), reverse=True)[:limit]
    return {
        "timestamp": time.time(),
        "process_count": len(procs),
        "total_cpu": total_cpu,
        "total_mem": total_mem,
        "top_processes": top,
    }


if __name__ == "__main__":
    print(scan_processes())
