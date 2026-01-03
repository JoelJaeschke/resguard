import os
import re
import uuid
import copy
import logging
import asyncio
import tomllib
import argparse

import dbus_fast
import dbus_fast.aio

from enum import StrEnum
from functools import partial
from typing import Optional, Any
from dataclasses import dataclass

logger = logging.getLogger(__name__)

RESGUARD_SERVICE_NAME = "com.resguard.Resguard1"
RESGUARD_MANAGER_INTERFACE_NAME = f"{RESGUARD_SERVICE_NAME}.Manager"
INTROSPECTION_XML = f"""
<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Hierarchy 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="{RESGUARD_MANAGER_INTERFACE_NAME}">
    <method name="CreateAllocation">
      <arg direction="in" type="t" name="memory"/>
      <arg direction="in" type="q" name="cores"/>
      <arg direction="in" type="a(sv)" name="kwargs"/>
      <arg direction="out" type="s" name="allocation_uuid"/>
    </method>
    <method name="AdjustAllocation">
      <arg direction="in" type="s" name="allocation_uuid"/>
      <arg direction="in" type="t" name="memory"/>
      <arg direction="in" type="q" name="cores"/>
      <arg direction="in" type="a(sv)" name="kwargs"/>
      <arg direction="out" type="s" name="allocation_uuid"/>
    </method>
    <method name="ReleaseAllocation">
      <arg direction="in" type="s" name="allocation_uuid"/>
      <arg direction="in" type="a(sv)" name="kwargs"/>
      <arg direction="out" type="s" name="allocation_uuid"/>
    </method>
    <method name="GetAllocation">
      <arg direction="in" type="a(sv)" name="kwargs"/>
      <arg direction="out" type="t" name="uid"/>
      <arg direction="out" type="s" name="allocation_uid"/>
      <arg direction="out" type="t" name="memory"/>
      <arg direction="out" type="q" name="cores"/>
    </method>
    <method name="GetAvailableResources">
      <arg direction="out" type="t" name="memory"/>
      <arg direction="out" type="q" name="cores"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg name="xml_data" type="s" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg direction="in" name="interface_name" type="s"/>
      <arg direction="in" name="property_name" type="s"/>
      <arg direction="out" name="value" type="v"/>
    </method>
    <method name="Set">
      <arg direction="in" name="interface_name" type="s"/>
      <arg direction="in" name="property_name" type="s"/>
      <arg direction="in" name="value" type="v"/>
    </method>
    <method name="GetAll">
      <arg direction="in" name="interface_name" type="s"/>
      <arg direction="out" name="props" type="a(sv)"/>
    </method>
    <signal name="PropertiesChanged">
        <arg name="interface_name" type="s"/>
        <arg name="changed_properties" type="a(sv)"/>
        <arg name="invalidated_properties" type="as"/>
    </signal>
  </interface>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping">
    </method>
    <method name="GetMachineId">
      <arg direction="out" name="machine_uuid" type="s"/>
    </method>
  </interface>
</node>
"""     

MEMORY_REGEX = re.compile(r"(?i)([0-9]*)(kib|kb|mib|mb|gib|gb|tib|tb)")

def string_to_bytes(memstr: str) -> int:
    if not isinstance(memstr, str):
        raise ValueError(f"expected string, but got '{type(memstr)}' instead")
    
    if memstr == "":
        raise ValueError("received empty string")

    # try to cast to int directly, if that is possible, assume it is given as bytes
    try:
        mem = int(memstr)
        return mem
    except Exception:
        pass

    match = MEMORY_REGEX.match(memstr)
    if match is None:
        raise ValueError(f"Could not convert '{memstr}' to byte value")
    
    mem = int(match.group(1))
    modifier_str = match.group(2).lower()
    modifier = {
        "kb": 1000,
        "kib": 1024,
        "mb": 1000 * 1000,
        "mib": 1024 * 1024,
        "gb": 1000 * 1000 * 1000,
        "gib": 1024 * 1024 * 1024,
        "tb": 1000 * 1000 * 1000 * 1000,
        "tib": 1024 * 1024 * 1024 * 1024
    }[modifier_str]

    return mem * modifier

UPPER_CORE_LIMIT = 8192
UPPER_MEMORY_LIMIT_BYTES = string_to_bytes("64TB")
SYSTEMD_CPU_INFINITY = 18446744073709551615
SYSTEMD_MEMORY_INFINITY = 18446744073709551615

class UserDoesNotExistError(Exception):
    ...

class RBACPermission(StrEnum):
    CreateAllocationForSelf = "CreateAllocationForSelf"
    AdjustAllocationForSelf = "AdjustAllocationForSelf"
    ReleaseAllocationForSelf = "ReleaseAllocationForSelf"
    ListAllocationForSelf = "ListAllocationForSelf"
    CreateAllocationForOther = "CreateAllocationForOther"
    AdjustAllocationForOther = "AdjustAllocationForOther"
    ReleaseAllocationForOther = "ReleaseAllocationForOther"
    ListAllocationForOther = "ListAllocationForOther"
    GetAvailableResources = "GetAvailableResources"

class RBAC(object):
    def __init__(self) -> None:
        self._users = {}
        self._default_deny_perms = {v: False for v in RBACPermission}

    def add_user(self, uid: int):
        if uid in self._users:
            raise ValueError(f"user '{uid}' already exists")

        self._users[uid] = copy.deepcopy(self._default_deny_perms)

    def set_user_permissions(self, uid: int, permissions: list[RBACPermission]):
        if not uid in self._users:
            raise ValueError(f"user '{uid}' does not exist")

        for perm in permissions:
            self._users[uid][perm] = True

    def user_is_controlled(self, uid: int):
        return uid in self._users

    def user_has_permission(self, uid: int, permission: RBACPermission) -> bool:
        if not uid in self._users:
            raise UserDoesNotExistError(f"user '{uid}' does not exist")
        
        return self._users[uid][permission]

class InsufficientResourcesError(Exception):
    ...

class UserHasExistingAllocationError(Exception):
    ...

class NoAllocationWithUUIDError(Exception):
    ...

class AllocationUUIDInvalidError(Exception):
    ...

class InvalidResourceRequestError(Exception):
    ...

class ResourceCounter:
    def __init__(self, min_memory: int, min_cores: int, max_memory: int, max_cores: int, default_memory: int, default_cores: int) -> None:
        self.min_cores = min_cores
        self.min_memory = min_memory

        self.max_cores = max_cores
        self.max_memory = max_memory
        
        self.default_cores = default_cores
        self.default_memory = default_memory
        
        self._available_cores = max_cores
        self._available_memory = max_memory

        self._active_allocation = {}
        self._user_to_alloc_map = {}

    def get_available_cores(self) -> int:
        return self._available_cores
    
    def get_available_memory(self) -> int:
        return self._available_memory

    def allocation_exists(self, alloc_uuid: str) -> bool:
        assert isinstance(alloc_uuid, str), "allocation uuid needs to be a string"
        return alloc_uuid in self._active_allocation

    def user_owns_allocation(self, uid: int, alloc_uuid: str) -> bool:
        assert isinstance(uid, int), "uid needs to be an integer"
        assert isinstance(alloc_uuid, str), "allocation uuid needs to be a string"
        return uid in self._user_to_alloc_map and self._user_to_alloc_map[uid] == alloc_uuid

    def get_allocation(self, uid: int) -> Optional[tuple[int, str, int, int]]:
        assert isinstance(uid, int), "uid needs to be an integer"

        alloc_uuid = self._user_to_alloc_map.get(uid)
        if alloc_uuid is None:
            return None

        data = self._active_allocation[alloc_uuid]
        return (uid, alloc_uuid, data["memory"], data["cores"])

    def create_allocation(self, uid: int, memory: int, cores: int, bypass_availability_check: bool = False) -> str:
        assert isinstance(uid, int), "uid needs to be an integer"
        assert isinstance(memory, int), "memory needs to be an integer"
        assert isinstance(cores, int), "cores needs to be an integer"

        # the rationale for having the bypass here is that there may be a situation where a user logs in
        # but there are no more allocatable resources from the view point of resguard. since we cannot/do not want to abort
        # the login, we over-allocate and hope that we do not run out of resources
        # TODO: while this is an internal API, this does open up the possibility to have negative available resources
        #       this is both wonky and also a risk as it may allow to heavily over-allocate when settings are wrong?
        if (memory > self._available_memory or cores > self._available_cores) and not bypass_availability_check:
            raise InsufficientResourcesError("not enough resources available to make allocation")

        if uid in self._user_to_alloc_map:
            raise UserHasExistingAllocationError(f"user {uid} has an existing allocation already")

        alloc_uuid = uuid.uuid4().hex
        assert not alloc_uuid in self._active_allocation, "uuid clash with existing allocations"

        self._active_allocation[alloc_uuid] = {"memory": memory, "cores": cores, "uid": uid}
        self._user_to_alloc_map[uid] = alloc_uuid

        self._available_cores -= cores
        self._available_memory -= memory

        return alloc_uuid
    
    def adjust_allocation(self, alloc_uuid: str, new_memory: int, new_cores: int) -> str:
        assert isinstance(alloc_uuid, str), "allocation uuid needs to be a string"
        assert isinstance(new_memory, int), "new_memory needs to be an integer"
        assert isinstance(new_cores, int), "new_cores needs to be an integer"

        if not alloc_uuid in self._active_allocation:
            raise AllocationUUIDInvalidError(f"could not find active allocation with uuid '{alloc_uuid}'")

        if new_memory <= self.min_memory or new_cores < self.min_cores:
            raise InvalidResourceRequestError(f"specify at least {self.min_cores} cores and {self.min_memory} bytes for the resource request")

        delta_mem = new_memory - self._active_allocation[alloc_uuid]["memory"]
        delta_cores = new_cores - self._active_allocation[alloc_uuid]["cores"]

        # if the delta is 0 or negative, we can ignore the check as giving back is always possible and not needing more is also not an issue
        if delta_cores > 0 and delta_cores > self._available_cores:
            raise InsufficientResourcesError(f"{self._available_cores} available cores are insufficient to accomodate increase by {delta_cores} cores for allocation")

        if delta_mem > 0 and delta_mem > self._available_memory:
            raise InsufficientResourcesError(f"{self._available_memory} available bytes are insufficient to accomodate increase by {delta_mem} bytes for allocation")

        current_allocation = self._active_allocation[alloc_uuid]
        self._active_allocation[alloc_uuid] = {"memory": new_memory, "cores": new_cores, "uid": current_allocation["uid"]}

        self._available_memory -= delta_mem
        self._available_cores -= delta_cores

        return alloc_uuid
    
    def release_allocation(self, alloc_uuid: str) -> str:
        assert isinstance(alloc_uuid, str), "allocation uuid needs to be a string"

        if not alloc_uuid in self._active_allocation:
            raise NoAllocationWithUUIDError(f"Could not find allocation with given UUID '{alloc_uuid}'")

        alloc = self._active_allocation[alloc_uuid]
        uid = alloc["uid"]
        memory = alloc["memory"]
        cores = alloc["cores"]

        self._available_cores += cores
        self._available_memory += memory

        del self._active_allocation[alloc_uuid]
        del self._user_to_alloc_map[uid]

        return alloc_uuid

async def get_user_uid(bus: dbus_fast.aio.MessageBus, caller: str) -> int:
    msg = dbus_fast.Message(
        destination="org.freedesktop.DBus",
        path="/org/freedesktop/DBus",
        interface="org.freedesktop.DBus",
        member="GetConnectionUnixUser",
        signature="s",
        body=[caller]
    )
    peer_id_msg = await bus.call(msg)

    return peer_id_msg.body[0]

async def _adjust_slice_raw(bus: dbus_fast.aio.MessageBus, uid: int, memory: int, cores: int):
    if not (isinstance(memory, int) and isinstance(cores, int)):
        raise ValueError(f"expected 'memory' and 'cores' to be integer values, but got '{type(memory)}' and '{type(cores)}'")

    msg = dbus_fast.Message(
        destination="org.freedesktop.systemd1",
        path="/org/freedesktop/systemd1",
        interface="org.freedesktop.systemd1.Manager",
        member="SetUnitProperties",
        signature="sba(sv)",
        body=[f"user-{uid}.slice", True, [("MemoryMax", dbus_fast.Variant("t", memory)), ("CPUQuotaPerSecUSec", dbus_fast.Variant("t", cores))]]
    )

    await bus.send(msg)
    return

async def reset_slice(bus: dbus_fast.aio.MessageBus, uid: int):
    await _adjust_slice_raw(bus=bus, uid=uid, memory=SYSTEMD_MEMORY_INFINITY, cores=SYSTEMD_CPU_INFINITY)
    return

async def adjust_slice(bus: dbus_fast.aio.MessageBus, uid: int, memory: int, cores: int):
    # Systemd expects memory in bytes and cores as usec value
    # This function expects cores as a positive integer number that specifies the number of cores
    # so 4 means use 4 cores. this is translated into usec by multiplying by 1 million
    await _adjust_slice_raw(bus=bus, uid=uid, memory=int(memory), cores=int(cores) * 1_000_000)
    return

def parse_varargs(varargs: list[tuple[str, dbus_fast.Variant]], args_of_interest: list[str]) -> dict[str, Any]:
    if len(varargs) == 0:
        return {}

    result = {}
    for elem in varargs:
        k, v = elem
        if k in args_of_interest:
            result[k] = v.value

    return result

async def handle_create_allocation(rc: ResourceCounter, rbac: RBAC, bus: dbus_fast.aio.MessageBus, msg: dbus_fast.Message):
    error = False
    error_type = None
    error_message = None

    caller = str(msg.sender)
    memory, cores, kwargs = msg.body # this is safe since dbus enforces schema on messages

    caller_uid = None
    try:
        caller_uid = await get_user_uid(bus=bus, caller=caller)
    except Exception as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.FAILED
        error_message = f"could not get uid for caller '{caller}'"

        logging.exception(error_message)

    if error or caller_uid is None:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    if cores < rc.min_cores or cores > rc.max_cores:
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=dbus_fast.constants.ErrorType.LIMITS_EXCEEDED,
            error_text=f"number of cores needs to be between {rc.min_cores} and {rc.max_cores}, got {cores} instead"
        )
        await bus.send(ret_msg)
        return

    if memory < rc.min_memory or memory > rc.max_memory:
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=dbus_fast.constants.ErrorType.LIMITS_EXCEEDED,
            error_text=f"memory needs to be between {rc.min_memory} and {rc.max_memory} bytes, but got {memory} bytes instead"
        )
        await bus.send(ret_msg)
        return

    varargs = parse_varargs(kwargs, ["target_uid"])
    if "target_uid" in varargs and varargs["target_uid"] != caller_uid:
        required_role = RBACPermission.CreateAllocationForOther
        uid = varargs["target_uid"]
    else:
        required_role = RBACPermission.CreateAllocationForSelf
        uid = caller_uid

    try:
        error = not rbac.user_has_permission(caller_uid, required_role)
        error_type = dbus_fast.constants.ErrorType.ACCESS_DENIED
        error_message = f"user '{caller_uid}' does not have required role '{required_role.value}'"

        if error:
            logging.critical(f"user '{caller_uid}' tried to create an allocation without having the required role '{required_role.value}'")
    except UserDoesNotExistError as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.ACCESS_DENIED
        error_message = f"user '{caller_uid}' does not have required role '{required_role.value}'"

        logging.critical(f"user '{caller_uid}' tried to create an allocation without being listed as a user of resguard")

    if error:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    alloc_uuid = None
    try:
        alloc_uuid = rc.create_allocation(uid=uid, memory=memory, cores=cores)
    except InsufficientResourcesError as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.LIMITS_EXCEEDED
        error_message = str(e)

        logging.exception(error_message)
    except UserHasExistingAllocationError as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.FAILED
        error_message = str(e)

        logging.exception(error_message)
    except Exception as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
        error_message = str(e)

        logging.exception(error_message)

    if error or alloc_uuid is None:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    try:
        await adjust_slice(bus, uid, memory, cores)
    except Exception as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
        error_message = str(e)

        logging.exception(error_message)

    if error:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    logger.info(f"user '{caller_uid}' created an allocation for user '{uid}' with {memory} bytes memory and {cores} CPUs")
    ret_msg = dbus_fast.Message.new_method_return(
        msg,
        signature="s",
        body=[alloc_uuid]
    )
    await bus.send(ret_msg)
    return

async def handle_adjust_allocation(rc: ResourceCounter, rbac: RBAC, bus: dbus_fast.aio.MessageBus, msg: dbus_fast.Message):
    error = False
    error_type = None
    error_message = None

    caller = str(msg.sender)
    alloc_uuid, new_memory, new_cores, kwargs = msg.body

    caller_uid = None
    try:
        caller_uid = await get_user_uid(bus=bus, caller=caller)
    except Exception as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.FAILED
        error_message = f"could not get uid for caller '{caller}'"

        logging.exception(error_message)

    if error or caller_uid is None:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    if new_cores < rc.min_cores or new_cores > rc.max_cores:
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=dbus_fast.constants.ErrorType.LIMITS_EXCEEDED,
            error_text=f"number of cores needs to be between {rc.min_cores} and {rc.max_cores}, got {new_cores} instead"
        )
        await bus.send(ret_msg)
        return

    if new_memory < rc.min_memory or new_memory > rc.max_memory:
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=dbus_fast.constants.ErrorType.LIMITS_EXCEEDED,
            error_text=f"memory needs to be between {rc.min_memory} and {rc.max_memory} bytes, but got {new_memory} bytes instead"
        )
        await bus.send(ret_msg)
        return

    varargs = parse_varargs(kwargs, ["target_uid"])
    if "target_uid" in varargs and varargs["target_uid"] != caller_uid:
        required_role = RBACPermission.AdjustAllocationForOther
        uid = varargs["target_uid"]
    else:
        required_role = RBACPermission.AdjustAllocationForSelf
        uid = caller_uid

    try:
        error = not rbac.user_has_permission(caller_uid, required_role)
        error_type = dbus_fast.constants.ErrorType.ACCESS_DENIED
        error_message = f"user '{caller_uid}' does not have required role '{required_role.value}'"

        if error:
            logger.critical(f"user '{caller_uid}' tried to adjust allocation '{alloc_uuid}' for user '{uid}' without having the required role '{required_role.value}'")
    except UserDoesNotExistError as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.ACCESS_DENIED
        error_message = f"user '{caller_uid}' does not have required role '{required_role.value}'"

        logger.critical(f"user '{caller_uid}' tried to adjust allocation '{alloc_uuid}' for user '{uid}', who is not a monitored user of resguard")

    if error:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    if not rc.allocation_exists(alloc_uuid=alloc_uuid):
        logger.critical(f"user '{caller_uid}' tried to adjust non-existent allocation '{alloc_uuid}' for user '{uid}'")

        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=dbus_fast.constants.ErrorType.INVALID_ARGS,
            error_text=f"allocation with uuid '{alloc_uuid}' does not exist"
        )
        await bus.send(ret_msg)
        return

    if not rc.user_owns_allocation(uid=uid, alloc_uuid=alloc_uuid):
        logger.critical(f"user '{caller_uid}' tried to adjust allocation '{alloc_uuid}' for user '{uid}' who does not own the allocation")

        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=dbus_fast.constants.ErrorType.INVALID_ARGS,
            error_text=f"user '{uid}' does not own allocation '{alloc_uuid}'"
        )
        await bus.send(ret_msg)
        return

    _, _, current_memory, current_cores = rc.get_allocation(uid) # type: ignore

    try:
        _ = rc.adjust_allocation(alloc_uuid=alloc_uuid, new_cores=new_cores, new_memory=new_memory)
    except AllocationUUIDInvalidError as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.INVALID_ARGS
        error_message = str(e)
    except InvalidResourceRequestError as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.INVALID_ARGS
        error_message = str(e)
    except InsufficientResourcesError as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.LIMITS_EXCEEDED
        error_message = str(e)
    except Exception as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
        error_message = "internal service error during allocation adjustment"

        logging.exception(error_message)
    
    if error:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    try:
        await adjust_slice(bus, uid, memory=new_memory, cores=new_cores)
    except Exception as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
        error_message = "internal service error during slice adjustment"

        logging.exception(error_message)

    if error:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    logger.info(f"user '{caller_uid}' adjusted an allocation for user '{uid}' to {new_memory} bytes memory and {new_cores} CPUs")
    ret_msg = dbus_fast.Message.new_method_return(
        msg,
        signature="s",
        body=[alloc_uuid]
    )
    await bus.send(ret_msg)
    return

async def handle_release_allocation(rc: ResourceCounter, rbac: RBAC, bus: dbus_fast.aio.MessageBus, msg: dbus_fast.Message):
    error = None
    error_type = None
    error_message = None

    caller = str(msg.sender)
    alloc_uuid, kwargs = msg.body

    caller_uid = None
    try:
        caller_uid = await get_user_uid(bus=bus, caller=caller)
    except Exception as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.FAILED
        error_message = f"could not get uid for caller '{caller}'"

    if error or caller_uid is None:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    varargs = parse_varargs(kwargs, ["target_uid"])
    if "target_uid" in varargs and varargs["target_uid"] != caller_uid:
        required_role = RBACPermission.ReleaseAllocationForOther
        uid = varargs["target_uid"]
    else:
        required_role = RBACPermission.ReleaseAllocationForSelf
        uid = caller_uid

    try:
        error = not rbac.user_has_permission(caller_uid, required_role)
        error_type = dbus_fast.constants.ErrorType.ACCESS_DENIED
        error_message = f"user '{caller_uid}' does not have required role '{required_role.value}'"

        if error:
            logging.critical(f"user '{caller_uid}' tried to create an allocation without having the required role '{required_role.value}'")
    except UserDoesNotExistError as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.ACCESS_DENIED
        error_message = f"user '{caller_uid}' does not have required role '{required_role.value}'"

        logging.critical(f"user '{caller_uid}' tried to create an allocation without being listed as a user of resguard")

    if error:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    if not rc.allocation_exists(alloc_uuid=alloc_uuid):
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=dbus_fast.constants.ErrorType.INVALID_ARGS,
            error_text=f"given allocation uuid '{alloc_uuid}' does not exist"
        )
        await bus.send(ret_msg)
        return

    if not rc.user_owns_allocation(uid=uid, alloc_uuid=alloc_uuid):
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=dbus_fast.constants.ErrorType.INVALID_ARGS,
            error_text=f"user '{uid}' does not own allocation '{alloc_uuid}'"
        )
        await bus.send(ret_msg)
        return

    try:
        await reset_slice(bus, uid=uid)
    except Exception as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
        error_message = "internal error during slice adjustment"

        logging.exception(error_message)

    if error:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    try:
        _ = rc.release_allocation(alloc_uuid=alloc_uuid)
    except NoAllocationWithUUIDError as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.INVALID_ARGS
        error_message = "did not find allocation with given UUID to release"

    if error:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    logger.info(f"user '{caller_uid}' released an allocation for user '{uid}'")
    ret_msg = dbus_fast.Message.new_method_return(
        msg,
        signature="s",
        body=[alloc_uuid]
    )
    await bus.send(ret_msg)
    return

async def handle_get_allocation(rc: ResourceCounter, rbac: RBAC, bus: dbus_fast.aio.MessageBus, msg: dbus_fast.Message):
    error = False
    error_type = None
    error_message = None

    caller = str(msg.sender)

    caller_uid: Optional[int] = None
    try:
        caller_uid = await get_user_uid(bus=bus, caller=caller)
    except Exception as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.FAILED
        error_message = f"could not get uid for caller '{caller}'"

    if error or caller_uid is None:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    varargs = parse_varargs(msg.body[0], ["target_uid"])
    if "target_uid" in varargs and varargs["target_uid"] != caller_uid:
        required_role = RBACPermission.ListAllocationForOther
        uid = varargs["target_uid"]
    else:
        required_role = RBACPermission.ListAllocationForSelf
        uid = caller_uid

    try:
        error = not rbac.user_has_permission(caller_uid, required_role)
        error_type = dbus_fast.constants.ErrorType.ACCESS_DENIED
        error_message = f"user '{caller_uid}' does not have required role '{required_role.value}'"

        if error:
            logging.critical(f"user '{caller_uid}' tried to create an allocation without having the required role '{required_role.value}'")
    except UserDoesNotExistError as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.ACCESS_DENIED
        error_message = f"user '{caller_uid}' does not have required role '{required_role.value}'"

        logging.critical(f"user '{caller_uid}' tried to create an allocation without being listed as a user of resguard")

    if error:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    allocation = rc.get_allocation(uid=uid)
    if allocation is None:
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=dbus_fast.constants.ErrorType.FAILED,
            error_text=f"no active allocation found for user '{caller_uid}'"
        )
        await bus.send(ret_msg)
        return

    logger.info(f"user '{caller_uid}' requested allocation information for user '{uid}'")
    ret_msg = dbus_fast.Message.new_method_return(
        msg,
        signature="tstq",
        body=[*allocation]
    )
    await bus.send(ret_msg)
    return

async def handle_get_available_resources(rc: ResourceCounter, rbac: RBAC, bus: dbus_fast.aio.MessageBus, msg: dbus_fast.Message):
    error = False
    error_type = None
    error_message = None

    caller = str(msg.sender)

    caller_uid: Optional[int] = None
    try:
        caller_uid = await get_user_uid(bus=bus, caller=caller)
    except Exception as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.FAILED
        error_message = f"could not get uid for caller '{caller}'"

        logging.exception(error_message)

    if error or caller_uid is None:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    required_role = RBACPermission.GetAvailableResources
    try:
        error = not rbac.user_has_permission(caller_uid, required_role)
        error_type = dbus_fast.constants.ErrorType.ACCESS_DENIED
        error_message = f"user '{caller_uid}' does not have required role '{required_role.value}'"

        if error:
            logging.critical(f"user '{caller_uid}' tried to create an allocation without having the required role '{required_role.value}'")
    except UserDoesNotExistError as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.ACCESS_DENIED
        error_message = f"user '{caller_uid}' does not have required role '{required_role.value}'"

        logging.critical(f"user '{caller_uid}' tried to create an allocation without being listed as a user of resguard")

    if error:
        assert not error_message is None, "error message needs to be set before exiting"
        assert not error_type is None, "error type needs to be set before exiting"
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=error_type,
            error_text=error_message
        )
        await bus.send(ret_msg)
        return

    logger.info(f"user '{caller_uid}' requested information on available resources")
    available_cores = rc.get_available_cores()
    availalbe_memory = rc.get_available_memory()
    ret_msg = dbus_fast.Message.new_method_return(
        msg,
        signature="tq",
        body=[availalbe_memory, available_cores]
    )
    await bus.send(ret_msg)
    return

def service_msg_handler(state: dict[str, Any], msg: dbus_fast.Message):
    rbac: RBAC = state["rbac"]
    rc: ResourceCounter = state["rc"]
    bus: dbus_fast.aio.MessageBus = state["bus"]

    return_code = False
    if (msg.interface == RESGUARD_MANAGER_INTERFACE_NAME and msg.message_type == dbus_fast.MessageType.METHOD_CALL):
        match msg.member:
            case 'CreateAllocation':
                asyncio.create_task(handle_create_allocation(rc, rbac, bus, msg))
                return_code = True
            case 'AdjustAllocation':
                asyncio.create_task(handle_adjust_allocation(rc, rbac, bus, msg))
                return_code = True
            case 'ReleaseAllocation':
                asyncio.create_task(handle_release_allocation(rc, rbac, bus, msg))
                return_code = True
            case 'GetAllocation':
                asyncio.create_task(handle_get_allocation(rc, rbac, bus, msg))
                return_code = True
            case 'GetAvailableResources':
                asyncio.create_task(handle_get_available_resources(rc, rbac, bus, msg))
                return_code = True
            case _:
                return_code = False

    return return_code

async def handle_user_login(rc: ResourceCounter, rbac: RBAC, bus: dbus_fast.aio.MessageBus, msg: dbus_fast.Message):
    uid, _ = msg.body
    if not rbac.user_is_controlled(uid):
        return

    try:
        _ = rc.create_allocation(uid=uid, memory=rc.default_memory, cores=rc.default_cores, bypass_availability_check=True)
    except Exception as e:
        logger.exception(f"error during resource allocation for user '{uid}' during login:\n{str(e)}")
    
    try:
        await adjust_slice(bus=bus, uid=uid, memory=rc.default_memory, cores=rc.default_cores)
    except Exception as e:
        logger.exception(f"error during slice adjustment for user '{uid}' during login:\n{str(e)}")

    logger.info(f"created new allocation for user '{uid}' with {rc.default_memory} bytes of memory and {rc.default_cores} CPUs during login")

    return

async def handle_user_logout(rc: ResourceCounter, rbac: RBAC, bus: dbus_fast.aio.MessageBus, msg: dbus_fast.Message):
    uid, _ = msg.body
    if not rbac.user_is_controlled(uid):
        return

    user_allocation = rc.get_allocation(uid)
    if user_allocation is None:
        return

    # TODO: since the login will always trigger a new allocation with default resources,
    #       is there even a need to reduce them here? can we just release the allocation since
    #       the user will not be around to work with them anyways?
    try:
        _ = rc.release_allocation(user_allocation[1])
    except Exception as e:
        logger.exception(f"error during resource release for user '{uid}' during logout:\n{str(e)}")

    logger.info(f"released allocation for user '{uid}' after logout")

    return

def signal_msg_handler(state: dict[str, Any], msg: dbus_fast.Message):
    rbac: RBAC = state["rbac"]
    rc: ResourceCounter = state["rc"]
    bus: dbus_fast.aio.MessageBus = state["bus"]

    return_code = False
    if (msg.interface == "org.freedesktop.login1.Manager" and msg.message_type == dbus_fast.MessageType.SIGNAL):
        match msg.member:
            case "UserNew":
                asyncio.create_task(handle_user_login(rc, rbac, bus, msg))
                return_code = True
            case "UserRemoved":
                asyncio.create_task(handle_user_logout(rc, rbac, bus, msg))
                return_code = True
            case _:
                return_code = False

    return return_code

def aux_msg_handler(machine_id: str, msg: dbus_fast.Message):
    if msg.interface == 'org.freedesktop.DBus.Introspectable' and msg.member == 'Introspect':
        ret_msg = dbus_fast.Message.new_method_return(
            msg,
            signature="s",
            body=[INTROSPECTION_XML]
        )
        return ret_msg
    
    if msg.interface == 'org.freedesktop.DBus.Peer' and msg.member == 'GetMachineId':
        ret_msg = dbus_fast.Message.new_method_return(
            msg,
            signature="s",
            body=[machine_id]
        )
        return ret_msg

    if msg.interface == 'org.freedesktop.DBus.Peer' and msg.member == 'Ping':
        ret_msg = dbus_fast.Message.new_method_return(
            msg
        )
        return ret_msg

    if msg.interface == 'org.freedesktop.DBus.Properties' and msg.member == 'Get':
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=dbus_fast.constants.ErrorType.UNKNOWN_PROPERTY,
            error_text="property does not exist"
        )
        return ret_msg

    if msg.interface == 'org.freedesktop.DBus.Properties' and msg.member == 'Set':
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=dbus_fast.constants.ErrorType.UNKNOWN_PROPERTY,
            error_text="property does not exist"
        )
        return ret_msg

    if msg.interface == 'org.freedesktop.DBus.Properties' and msg.member == 'GetAll':
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=dbus_fast.constants.ErrorType.UNKNOWN_PROPERTY,
            error_text="no properties exist"
        )
        return ret_msg

    return False

@dataclass(frozen=True)
class Config:
    database_path: str
    controlled_users: list[int]
    user_permissions: dict[int, list[RBACPermission]]
    min_cores: int
    min_memory: int
    max_cores: int
    max_memory: int
    default_cores: int
    default_memory: int

def read_config(path: str) -> Config:
    if not os.path.exists(path):
        raise RuntimeError(f"could not find configuration file at '{path}'")
    
    with open(path, "rb") as f:
        config_data = tomllib.load(f) # type: ignore

    missing_keys = []
    required_keys = [
        ("resguard", "database_path"),
        ("users", "controlled_users"),
        ("users", "permissions"),
        ("resources", "min_memory"),
        ("resources", "min_cores"),
        ("resources", "max_memory"),
        ("resources", "max_cores"),
        ("resources", "default_memory"),
        ("resources", "default_cores")
    ]
    for key in required_keys:
        if not (key[0] in config_data and key[1] in config_data[key[0]]):
            missing_keys.append(key)

    if len(missing_keys) > 0:
        missing_keys_string = [f"'{'\' > \''.join(key)}'" for key in missing_keys]
        raise ValueError(f"missing keys from config data: {', '.join(missing_keys_string)}")

    try:
        database_path = str(config_data["resguard"]["database_path"])

        controlled_users = [int(elem) for elem in config_data["users"]["controlled_users"]]
        rbac_reverse_lookup = {
            v.value: v for v in RBACPermission
        }
        user_permissions: dict[int, list[RBACPermission]] = {}
        for row in config_data["users"]["permissions"]:
            for uid, perms in row.items():
                if uid in user_permissions:
                    raise ValueError(f"duplicate uid '{uid}' found in permissions")

                parsed_perms = []
                for perm in perms:
                    try:
                        parsed_perm = rbac_reverse_lookup[perm]
                    except KeyError as e:
                        raise ValueError(f"rbac permission '{perm}' is unknown")
                    parsed_perms.append(parsed_perm)

                user_permissions[int(uid)] = parsed_perms

        min_cores = int(config_data["resources"]["min_cores"])
        min_mem_string = str(config_data["resources"]["min_memory"])
        min_memory = string_to_bytes(min_mem_string)

        max_cores = int(config_data["resources"]["max_cores"])
        max_mem_string = str(config_data["resources"]["max_memory"])
        max_memory = string_to_bytes(max_mem_string)
        
        default_cores = int(config_data["resources"]["default_cores"])
        default_mem_string = str(config_data["resources"]["default_memory"])
        default_memory = string_to_bytes(default_mem_string)
    except Exception as e:
        raise ValueError("could not parse configuration data") from e
    
    return Config(
        database_path=database_path,
        controlled_users=controlled_users,
        user_permissions=user_permissions,
        min_cores=min_cores,
        min_memory=min_memory,
        max_cores=max_cores,
        max_memory=max_memory,
        default_cores=default_cores,
        default_memory=default_memory
    )

def read_machine_id() -> str:
    with open("/var/lib/dbus/machine-id", "r") as f:
        machine_id = f.read()

    return machine_id

async def add_match_rule(bus: dbus_fast.aio.MessageBus, match_rule: str) -> None:
    msg = dbus_fast.Message(
        destination="org.freedesktop.DBus",
        path="/org/freedesktop/DBus",
        interface="org.freedesktop.DBus",
        member="AddMatch",
        signature="s",
        body=[match_rule]
    )

    await bus.call(msg)
    return

async def get_existing_allocations_after_start(rc: ResourceCounter, rbac: RBAC, bus: dbus_fast.aio.MessageBus):
    try:
        active_users_response = await bus.call(
            dbus_fast.Message(
                destination="org.freedesktop.login1",
                path="/org/freedesktop/login1",
                interface="org.freedesktop.login1.Manager",
                member="ListUsers"
            )
        )
    except Exception as e:
        raise RuntimeError("could not iterate active sessions after start") from e

    active_uids = [elem[0] for elem in active_users_response.body[0]]
    controlled_active_uids = [active_uid for active_uid in active_uids if rbac.user_is_controlled(active_uid)]

    if len(controlled_active_uids) == 0:
        return

    reqs = {}
    for uid in controlled_active_uids:
        # TODO: This should be fine, but is there any reason to first call
        #       org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager GetUnit with user-{uid}.slice?
        slice_path = f"/org/freedesktop/systemd1/unit/user_2d{uid}_2eslice"

        memory_result = asyncio.create_task(
                bus.call(
                dbus_fast.Message(
                    destination="org.freedesktop.systemd1",
                    path=slice_path,
                    interface="org.freedesktop.DBus.Properties",
                    member="Get",
                    signature="ss",
                    body=["org.freedesktop.systemd1.Slice", "MemoryMax"]
                )
            )
        )
        reqs[memory_result] = (uid, "memory")

        cpu_result = asyncio.create_task(
            bus.call(
                dbus_fast.Message(
                    destination="org.freedesktop.systemd1",
                    path=slice_path,
                    interface="org.freedesktop.DBus.Properties",
                    member="Get",
                    signature="ss",
                    body=["org.freedesktop.systemd1.Slice", "CPUQuotaPerSecUSec"]
                )
            )
        )
        reqs[cpu_result] = (uid, "cpu")

    done, pending = await asyncio.wait(reqs)
    if len(pending) > 0:
        raise RuntimeError("failed to get responses to all calls in time")

    user_resources = {}
    for fut in done:
        uid, resource_type = reqs[fut]
        result_value = fut.result().body[0].value

        if not uid in user_resources:
            user_resources[uid] = {}
        if resource_type == "memory":
            user_resources[uid]["memory"] = result_value if result_value != SYSTEMD_MEMORY_INFINITY else None
        if result_value == "cpu":
            user_resources[uid]["cpu"] = result_value if result_value != SYSTEMD_CPU_INFINITY else None

    for uid, resources in user_resources.items():
        # assume in this case that these settings are by design and outside of the control of resguard
        # assume that default settings of infinity are the default for release allocations
        if resources["memory"] is None or resources["cpu"] is None:
            continue

        _ = rc.create_allocation(uid=uid, memory=resources["memory"], cores=resources["cpu"])

async def main():
    argparser = argparse.ArgumentParser(
        prog="resguard",
        description="resguard is a daemon to manage computational resources on multi-user workstations using a per-user allocation scheme"
    )
    argparser.add_argument("-c", "--config", required=True)

    args = argparser.parse_args()
    config = read_config(args.config)

    rc = ResourceCounter(
        min_memory=config.min_memory, min_cores=config.min_cores,
        max_memory=config.max_memory, max_cores=config.max_cores,
        default_memory=config.default_memory, default_cores=config.default_cores
    )

    bus = dbus_fast.aio.MessageBus(bus_type=dbus_fast.BusType.SYSTEM)

    rbac = RBAC()
    for uid in config.controlled_users:
        rbac.add_user(uid=uid)
    for uid, permissions in config.user_permissions.items():
        rbac.set_user_permissions(uid, permissions=permissions)

    state = {"rc": rc, "rbac": rbac, "bus": bus}

    try:
        machine_id = read_machine_id()
    except Exception as e:
        raise RuntimeError("could not read machine-id") from e

    bus.add_message_handler(partial(aux_msg_handler, machine_id))
    bus.add_message_handler(partial(service_msg_handler, state))
    bus.add_message_handler(partial(signal_msg_handler, state))

    try:
        await bus.connect()
        await bus.request_name(RESGUARD_SERVICE_NAME)
    except dbus_fast.InvalidBusNameError as e:
        raise RuntimeError(f"could not establish bus connection at '{RESGUARD_SERVICE_NAME}', is another instance already running?") from e
    except Exception as e:
        raise RuntimeError(f"could not establish bus connection") from e

    user_login_match_rule = f"type='signal',sender='org.freedesktop.login1',interface='org.freedesktop.login1.Manager',member='UserNew',path='/org/freedesktop/login1'"
    user_logout_match_rule = f"type='signal',sender='org.freedesktop.login1',interface='org.freedesktop.login1.Manager',member='UserRemoved',path='/org/freedesktop/login1'"
    try:
        await add_match_rule(bus, user_login_match_rule)
        await add_match_rule(bus, user_logout_match_rule)
    except Exception as e:
        raise RuntimeError("could not attach user login and logout signals") from e

    await get_existing_allocations_after_start(rc=rc, rbac=rbac, bus=bus)

    await bus.wait_for_disconnect()

asyncio.run(main())