"""Run sslyze against each target and turn the result into HostResults."""

from __future__ import annotations

import warnings

from cryptography.utils import CryptographyDeprecationWarning

warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)

from sslyze import (  # noqa: E402
    ScanCommand,
    ScanCommandAttemptStatusEnum,
    Scanner,
    ServerNetworkConfiguration,
    ServerNetworkLocation,
    ServerScanRequest,
    ServerScanStatusEnum,
)

from .model import HostResult  # noqa: E402
from .rules import evaluate  # noqa: E402

SCAN_COMMANDS = {
    ScanCommand.CERTIFICATE_INFO,
    ScanCommand.SSL_2_0_CIPHER_SUITES,
    ScanCommand.SSL_3_0_CIPHER_SUITES,
    ScanCommand.TLS_1_0_CIPHER_SUITES,
    ScanCommand.TLS_1_1_CIPHER_SUITES,
    ScanCommand.TLS_1_2_CIPHER_SUITES,
    ScanCommand.TLS_1_3_CIPHER_SUITES,
    ScanCommand.TLS_COMPRESSION,
    ScanCommand.SESSION_RENEGOTIATION,
    ScanCommand.SUPPORTED_GROUPS,
}


def scan_hosts(targets: list[tuple[str, int]], timeout: float = 10.0) -> list[HostResult]:
    requests = []
    for host, port in targets:
        requests.append(
            ServerScanRequest(
                server_location=ServerNetworkLocation(hostname=host, port=port),
                network_configuration=ServerNetworkConfiguration(
                    tls_server_name_indication=host, network_timeout=int(timeout)
                ),
                scan_commands=SCAN_COMMANDS,
            )
        )

    scanner = Scanner()
    scanner.queue_scans(requests)

    results: dict[str, HostResult] = {}
    for server_result in scanner.get_results():
        loc = server_result.server_location
        hr = HostResult(host=loc.hostname, port=loc.port)
        results[hr.target] = hr

        if server_result.scan_status != ServerScanStatusEnum.COMPLETED:
            trace = server_result.connectivity_error_trace
            hr.errors.append(
                f"no connectivity: {trace.exception_class.__name__ if trace else 'unknown'}"
            )
            continue

        attempts = server_result.scan_result
        for cmd in SCAN_COMMANDS:
            attempt = getattr(attempts, cmd.value)
            if attempt.status == ScanCommandAttemptStatusEnum.ERROR:
                hr.errors.append(f"{cmd.value}: {attempt.error_reason.name}")

        evaluate(attempts, hr)

    # Preserve the order the user gave.
    return [results[f"{h}:{p}"] for h, p in targets if f"{h}:{p}" in results]
