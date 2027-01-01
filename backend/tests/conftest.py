"""Shared fixtures for SNMP tests."""

from __future__ import annotations

import pytest
from pysnmp.hlapi.v3arch.asyncio import ObjectIdentity, ObjectType, SnmpEngine
from pysnmp.smi.view import MibViewController


@pytest.fixture(scope="module")
def resolve_varbind():
    """Build MIB-resolved ObjectType varbinds the way pysnmp returns them (lookupMib=True)."""
    engine = SnmpEngine()
    mib_view = MibViewController(engine.get_mib_builder())

    def _make(oid, value):
        varbind = ObjectType(ObjectIdentity(oid), value)
        varbind.resolve_with_mib(mib_view)
        return varbind

    yield _make
    engine.close_dispatcher()
