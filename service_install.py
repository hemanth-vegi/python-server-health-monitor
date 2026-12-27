"""OS service registration generator for Linux systemd and Windows Task Scheduler (v7.0)."""
import sys
from pathlib import Path

DEFAULT_SERVICE_NAME = "server-health-monitor"
DEFAULT_TASK_NAME = "ServerHealthMonitor"


def _quote_systemd(value):
    text = str(value)
    if any(ch in text for ch in (" ", "\t", '"', "\\")):
        escaped = text.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return text


def _quote_powershell(value):
    return "'" + str(value).replace("'", "''") + "'"


def generate_systemd_unit(
    python_exe=None,
    project_dir=None,
    host="0.0.0.0",
    port=8080,
    user=None,
    service_name=DEFAULT_SERVICE_NAME,
):
    """Return a ready-to-use Linux systemd unit file string."""
    py_path = str(Path(python_exe or sys.executable).resolve())
    proj_path = str(Path(project_dir or Path(__file__).parent).resolve())
    script_path = str(Path(proj_path) / "server_health.py")
    user_line = f"User={user}\n" if user else ""

    return (
        "[Unit]\n"
        f"Description=Python Server Health Monitor v7.0 ({service_name})\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"{user_line}"
        f"WorkingDirectory={_quote_systemd(proj_path)}\n"
        f"ExecStart={_quote_systemd(py_path)} {_quote_systemd(script_path)} --web --host {host} --port {int(port)}\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "Environment=PYTHONUNBUFFERED=1\n"
        "# Optional secrets:\n"
        "# Environment=HEALTH_API_TOKEN=replace-with-strong-token\n"
        "# Environment=HEALTH_WEB_PASSWORD=replace-with-strong-password\n"
        "# Environment=HEALTH_SMTP_PASSWORD=replace-with-smtp-password\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def generate_windows_task_script(
    python_exe=None,
    project_dir=None,
    host="127.0.0.1",
    port=8080,
    task_name=DEFAULT_TASK_NAME,
):
    """Return a PowerShell script that registers a Windows Scheduled Task."""
    py_path = str(Path(python_exe or sys.executable).resolve())
    proj_path = str(Path(project_dir or Path(__file__).parent).resolve())
    script_path = str(Path(proj_path) / "server_health.py")
    arg_str = f'"{script_path}" --web --host {host} --port {int(port)}'

    return (
        "# Register Python Server Health Monitor v7.0 as a Windows Scheduled Task\n"
        "# Run this script from an elevated PowerShell prompt.\n"
        "$ErrorActionPreference = 'Stop'\n"
        "\n"
        f"$TaskName = {_quote_powershell(task_name)}\n"
        f"$PythonExe = {_quote_powershell(py_path)}\n"
        f"$WorkingDir = {_quote_powershell(proj_path)}\n"
        f"$Arguments = {_quote_powershell(arg_str)}\n"
        "\n"
        "$Action = New-ScheduledTaskAction -Execute $PythonExe -Argument $Arguments -WorkingDirectory $WorkingDir\n"
        "$Trigger = New-ScheduledTaskTrigger -AtStartup\n"
        "$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)\n"
        "$Principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest\n"
        "\n"
        "Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Description 'Python Server Health Monitor v7.0' -Force\n"
        "Start-ScheduledTask -TaskName $TaskName\n"
        "Write-Host \"Registered and started scheduled task '$TaskName'.\"\n"
    )


def generate_service(target, python_exe=None, project_dir=None, host=None, port=8080, user=None):
    """Dispatch OS service artifact generation for 'systemd' or 'windows-task'."""
    normalized = str(target or "").strip().lower()
    if normalized == "systemd":
        return generate_systemd_unit(
            python_exe=python_exe,
            project_dir=project_dir,
            host=host or "0.0.0.0",
            port=port,
            user=user,
        )
    if normalized == "windows-task":
        return generate_windows_task_script(
            python_exe=python_exe,
            project_dir=project_dir,
            host=host or "127.0.0.1",
            port=port,
        )
    raise ValueError(f"Unsupported service target '{target}'. Expected 'systemd' or 'windows-task'.")
