"""Tests for IP address lookup module."""

from unittest.mock import patch

import pytest
import requests

from cybershield.ip_lookup import lookup_ip


def test_invalid_ip_format():
    with pytest.raises(ValueError, match="Invalid IP address format"):
        lookup_ip("not-an-ip")


def test_private_ip_rejected():
    with pytest.raises(ValueError, match="private network address"):
        lookup_ip("192.168.1.1")


def test_loopback_ip_rejected():
    with pytest.raises(ValueError, match="loopback address"):
        lookup_ip("127.0.0.1")


def test_reserved_ip_rejected():
    with pytest.raises(ValueError, match="reserved network address"):
        lookup_ip("240.0.0.1")


@patch("cybershield.ip_lookup.requests.get")
def test_successful_lookup(mock_get):
    mock_response = mock_get.return_value
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "ip": "8.8.8.8",
        "country_name": "United States",
        "city": "Mountain View",
        "asn": "AS15169 Google LLC",
        "org": "Google LLC",
        "timezone": "America/Los_Angeles",
    }

    res = lookup_ip("8.8.8.8")
    assert res["ip"] == "8.8.8.8"
    assert res["country"] == "United States"
    assert res["city"] == "Mountain View"
    assert res["isp"] == "AS15169 Google LLC"
    assert res["org"] == "Google LLC"
    assert res["timezone"] == "America/Los_Angeles"


@patch("cybershield.ip_lookup.requests.get")
def test_timeout_handling(mock_get):
    mock_get.side_effect = requests.exceptions.Timeout("Timeout")
    with pytest.raises(TimeoutError, match="timed out"):
        lookup_ip("8.8.8.8")


@patch("cybershield.ip_lookup.requests.get")
def test_connection_error_handling(mock_get):
    mock_get.side_effect = requests.exceptions.ConnectionError("Connection error")
    with pytest.raises(ConnectionError, match="Failed to connect"):
        lookup_ip("8.8.8.8")


@patch("cybershield.ip_lookup.requests.get")
def test_rate_limit_429(mock_get):
    mock_response = mock_get.return_value
    mock_response.status_code = 429
    with pytest.raises(RuntimeError, match="rate limit exceeded"):
        lookup_ip("8.8.8.8")


@patch("cybershield.ip_lookup.requests.get")
def test_api_error_response(mock_get):
    mock_response = mock_get.return_value
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "error": True,
        "reason": "Invalid IP",
    }
    with pytest.raises(RuntimeError, match="IP lookup error: Invalid IP"):
        lookup_ip("8.8.8.8")
