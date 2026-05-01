"""Tests for scanner modules."""

import socket
import stat
from pathlib import Path
from unittest.mock import patch, MagicMock
from system_vuln_scanner.models import Finding, Severity
from system_vuln_scanner.scanners import (
    scan_network_ports,
    scan_listeners,
    scan_hardening,
    scan_system_posture,
)


class TestNetworkPorts:
    """Test network port scanner."""

    @patch("socket.create_connection")
    def test_open_port_detected(self, mock_connect):
        mock_connect.return_value.__enter__ = MagicMock()
        mock_connect.return_value.__exit__ = MagicMock(return_value=False)
        
        findings = scan_network_ports(host="127.0.0.1")
        # Should find port 22 (SSH) as open in mock
        assert len(findings) > 0
        assert any("22" in f.id for f in findings)

    @patch("socket.create_connection")
    def test_closed_port_not_reported(self, mock_connect):
        mock_connect.side_effect = OSError("Connection refused")
        
        findings = scan_network_ports(host="127.0.0.1")
        # Only the "no probed ports" INFO finding
        assert len(findings) == 1
        assert findings[0].severity == Severity.INFO

    def test_returns_findings_list(self):
        with patch("socket.create_connection", side_effect=OSError("Refused")):
            findings = scan_network_ports(host="127.0.0.1")
            assert isinstance(findings, list)
            assert all(isinstance(f, Finding) for f in findings)


class TestListeners:
    """Test listener scanner (ss command parsing)."""

    @patch("subprocess.check_output")
    def test_ss_output_parsed(self, mock_subprocess):
        mock_subprocess.return_value = b"""NetId  State   Recv-Q  Send-Q  Local Address:Port  Peer Address:Port
tcp    LISTEN  0       128          0.0.0.0:22         0.0.0.0:*
tcp    LISTEN  0       128        127.0.0.1:631        0.0.0.0:*"""
        findings = scan_listeners()
        assert len(findings) > 0
        # Should flag 0.0.0.0:22 as listening on all interfaces
        assert any("0.0.0.0" in str(f.evidence) for f in findings)

    @patch("subprocess.check_output")
    def test_ss_command_not_available(self, mock_subprocess):
        mock_subprocess.side_effect = FileNotFoundError()
        findings = scan_listeners()
        # Should return empty list or error finding
        assert isinstance(findings, list)

    def test_returns_findings_list(self):
        with patch("subprocess.check_output", side_effect=FileNotFoundError()):
            findings = scan_listeners()
            assert isinstance(findings, list)


class TestHardening:
    """Test hardening scanner (SSH config, etc.)."""

    @patch("pathlib.Path.exists")
    @patch("pathlib.Path.read_text")
    def test_ssh_root_login_detected(self, mock_read, mock_exists):
        mock_exists.return_value = True
        mock_read.return_value = """# SSH config
PermitRootLogin yes
PasswordAuthentication yes
"""
        findings = scan_hardening()
        assert len(findings) > 0
        # Should detect PermitRootLogin
        assert any("root" in f.id.lower() or "ssh" in f.id.lower() for f in findings)

    @patch("pathlib.Path.exists")
    def test_sshd_not_present(self, mock_exists):
        mock_exists.return_value = False
        findings = scan_hardening()
        # Should handle missing sshd_config gracefully
        assert isinstance(findings, list)


class TestSystemPosture:
    """Test system posture scanner."""

    @patch("subprocess.check_output")
    def test_kernel_version_check(self, mock_subprocess):
        mock_subprocess.return_value = b"Linux version 5.10.0-amd64"
        findings = scan_system_posture()
        assert isinstance(findings, list)
        assert all(isinstance(f, Finding) for f in findings)

    def test_returns_findings_list(self):
        findings = scan_system_posture()
        assert isinstance(findings, list)


class TestHardeningNewChecks:
    """Test new stronger checks in hardening scanner."""

    @patch("pathlib.Path.is_file")
    @patch("pathlib.Path.stat")
    def test_sudoers_world_writable(self, mock_stat, mock_is_file):
        mock_is_file.return_value = True
        # World-writable mode
        mock_stat.return_value.st_mode = stat.S_IWOTH | 0o644
        findings = scan_hardening()
        assert any("sudoers-world-writable" in f.id for f in findings)

    @patch("pathlib.Path.is_dir")
    @patch("pathlib.Path.iterdir")
    @patch("pathlib.Path.stat")
    def test_world_writable_sensitive(self, mock_stat, mock_iterdir, mock_is_dir):
        mock_is_dir.return_value = True
        mock_iterdir.return_value = [Path("/etc/testfile")]
        # World-writable mode
        mock_stat.return_value.st_mode = stat.S_IWOTH | 0o644
        findings = scan_hardening()
        assert any("world-writable" in f.id for f in findings)

    @patch("pathlib.Path.exists")
    @patch("pathlib.Path.stat")
    def test_docker_socket(self, mock_stat, mock_exists):
        mock_exists.return_value = True
        mock_stat.return_value.st_mode = 0o660  # Not world-writable, sev=HIGH
        findings = scan_hardening()
        assert any("docker-sock" in f.id for f in findings)

    @patch("subprocess.run")
    def test_ufw_inactive(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="Status: inactive\n"
        )
        findings = scan_hardening()
        assert any("ufw-inactive" in f.id for f in findings)

    @patch("subprocess.run")
    def test_iptables_accept(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="Chain INPUT (policy ACCEPT)\n"
        )
        findings = scan_hardening()
        assert any("iptables-accept" in f.id for f in findings)
