import os
import re
import sys
import uuid
import json
import copy
import logging
import asyncio
import tomllib
import argparse

import dbus_fast
import dbus_fast.aio

from enum import StrEnum
from functools import partial, wraps
from typing import Awaitable, Callable, Optional, Any
from dataclasses import dataclass

RELEVANT_LOG_RECORD_ELEMENTS = ["created", "message", "levelname", "pathname", "lineno", "funcName", "exc_info", "exc_text", "stack_info"]
class JSONLoggingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        super(JSONLoggingFormatter, self).format(record)
        output = {k: record.__dict__[k] for k in RELEVANT_LOG_RECORD_ELEMENTS}
        return json.dumps(output)

logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)

json_formatter = JSONLoggingFormatter()
console_handler = logging.StreamHandler()
console_handler.setFormatter(json_formatter)

logger.addHandler(console_handler)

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

class ResguardError(StrEnum):
    NO_ALLOCATION_FOUND = f"{RESGUARD_SERVICE_NAME}.Error.NoAllocationFound"
    TRANSACTION_ONGOING = f"{RESGUARD_SERVICE_NAME}.Error.TransactionOngoing"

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

    match = MEMORY_REGEX.match(memstr.replace(" ", ""))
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
        self._user_is_controlled = set()
        self._default_deny_perms = {v: False for v in RBACPermission}

    def add_user(self, uid: int, is_resource_controlled: bool):
        if (uid in self._users) or (uid in self._user_is_controlled):
            raise ValueError(f"user '{uid}' already exists")

        self._users[uid] = copy.deepcopy(self._default_deny_perms)
        if is_resource_controlled:
            self._user_is_controlled.add(uid)

    def set_user_permissions(self, uid: int, permissions: list[RBACPermission]):
        if not uid in self._users:
            raise ValueError(f"user '{uid}' does not exist")

        for perm in permissions:
            self._users[uid][perm] = True

    def user_is_resource_controlled(self, uid: int):
        return uid in self._user_is_controlled

    def user_has_permission(self, uid: int, permission: RBACPermission) -> bool:
        if not uid in self._users:
            raise UserDoesNotExistError(f"user '{uid}' does not exist")

        return self._users[uid][permission]

RESGUARD_OP_REQUIRED_ROLES = {
    "CreateAllocation": {"self": [RBACPermission.CreateAllocationForSelf], "other": [RBACPermission.CreateAllocationForOther]},
    "AdjustAllocation": {"self": [RBACPermission.AdjustAllocationForSelf], "other": [RBACPermission.AdjustAllocationForOther]},
    "ReleaseAllocation": {"self": [RBACPermission.ReleaseAllocationForSelf], "other": [RBACPermission.ReleaseAllocationForOther]},
    "GetAllocation": {"self": [RBACPermission.ListAllocationForSelf], "other": [RBACPermission.ListAllocationForOther]},
    "GetAvailableResources": {"self": [RBACPermission.GetAvailableResources], "other": [RBACPermission.GetAvailableResources]},
}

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

class TransactionOngoingError(Exception):
    ...

class InternalStateError(Exception):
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

        self._pending_allocation: Optional[tuple[str, Optional[dict[str, int]], Optional[dict[str, int]]]] = None
        self._active_allocation: dict[str, dict[str, int]] = {}
        self._user_to_alloc_map: dict[int, str] = {}

        self.lock = asyncio.Lock()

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

        if alloc_uuid not in self._active_allocation:
            raise InternalStateError(f"user '{uid}' owns non-existant allocation '{alloc_uuid}'")

        data = self._active_allocation[alloc_uuid]
        return (uid, alloc_uuid, data["memory"], data["cores"])

    def commit(self):
        allocation_change = self._pending_allocation
        if allocation_change is None:
            raise RuntimeError(f"there is no pending transaction to commit")

        handled = False
        alloc_uuid, current_alloc, new_alloc = allocation_change

        # this means we are newly allocating a session
        if not handled and (current_alloc is None and not new_alloc is None):
            uid, cores, memory = new_alloc["uid"], new_alloc["cores"], new_alloc["memory"]

            self._available_cores -= cores
            self._available_memory -= memory

            self._pending_allocation = None
            self._active_allocation[alloc_uuid] = new_alloc
            self._user_to_alloc_map[uid] = alloc_uuid

            handled = True

        # this means we are adjusting an allocation
        if not handled and (not current_alloc is None and not new_alloc is None):
            current_uid, current_cores, current_mem = current_alloc["uid"], current_alloc["cores"], current_alloc["memory"]
            new_uid, new_cores, new_mem = new_alloc["uid"], new_alloc["cores"], new_alloc["memory"]
            assert current_uid == new_uid, f"current uid '{current_uid}' and new uid '{new_uid}' do not match"

            delta_memory = new_mem - current_mem
            delta_cores = new_cores - current_cores

            self._available_cores -= delta_cores
            self._available_memory -= delta_memory

            self._pending_allocation = None
            self._active_allocation[alloc_uuid] = new_alloc
            self._user_to_alloc_map[current_uid] = alloc_uuid

            handled = True

        # finally the case of deallocation
        if not handled and (not current_alloc is None and new_alloc is None):
            uid, cores, memory = current_alloc["uid"], current_alloc["cores"], current_alloc["memory"]

            self._pending_allocation = None
            removed_alloc_uuid = self._active_allocation.pop(alloc_uuid, None)
            removed_uid = self._user_to_alloc_map.pop(uid, None)

            if (removed_alloc_uuid is None) != (removed_uid is None):
                logger.error(f"internal state was partial after deallocation: removed alloc uuid '{removed_alloc_uuid}' and user uid '{removed_uid}'")
                raise RuntimeError(f"invalid internal state detected for allocation '{alloc_uuid}'")

            if removed_alloc_uuid is None and removed_uid is None:
                logger.warning(f"invalid state for allocation uuid '{alloc_uuid}': allocation uuid and uid were already removed before committing the transaction. this likely indicates the user logged off by themselves during the transation")
            else:
                self._available_cores += cores
                self._available_memory += memory

            handled = True

        if not handled:
            raise RuntimeError(f"ran into unhandeled case for allocation '{alloc_uuid}'")

        return
    
    def abort(self):
        if self._pending_allocation is None:
            return

        self._pending_allocation = None

        return

    def force_create_allocation(self, uid: int, memory: int, cores: int) -> str:
        # the rationale for having this method here is that there may be a situation where a user logs in
        # but there are no more allocatable resources from the view point of resguard. since we cannot/do not want to abort
        # the login, we over-allocate and hope that we do not run out of resources in this case
        # TODO: this allows for having negative memory and/or cores. this is an active decision to always allow user login,
        #       but does open up the issue of what to do when resources are negative. we could optionally decrease other users'
        #       allocations to make space or use memory.high limits below the allocation of all users to aggresively reclaim space
        #       but this may come at the cost of having slow processes that run right at the edge of the allocation

        assert isinstance(uid, int), "uid needs to be an integer"
        assert isinstance(memory, int), "memory needs to be an integer"
        assert isinstance(cores, int), "cores needs to be an integer"

        if uid in self._user_to_alloc_map:
            raise UserHasExistingAllocationError(f"user {uid} has an existing allocation already")

        alloc_uuid = uuid.uuid4().hex
        assert not alloc_uuid in self._active_allocation, "uuid clash with existing allocations"

        self._active_allocation[alloc_uuid] = {"memory": memory, "cores": cores, "uid": uid}
        self._user_to_alloc_map[uid] = alloc_uuid

        self._available_cores -= cores
        self._available_memory -= memory

        return alloc_uuid

    def create_allocation(self, uid: int, memory: int, cores: int) -> str:
        assert isinstance(uid, int), "uid needs to be an integer"
        assert isinstance(memory, int), "memory needs to be an integer"
        assert isinstance(cores, int), "cores needs to be an integer"

        if (memory > self._available_memory or cores > self._available_cores):
            raise InsufficientResourcesError("not enough resources available to make allocation")

        if uid in self._user_to_alloc_map:
            raise UserHasExistingAllocationError(f"user '{uid}' already has an existing allocation")

        if not self._pending_allocation is None:
            raise TransactionOngoingError(f"there is currently a transaction ongoing, try again in a few seconds. this likely indicates that a lock is missing somewhere, as the critical section should not be interruptible")

        # the chances of a duplicate case being hit are incredibly small, but guard against it anyways
        alloc_uuid = uuid.uuid4().hex
        while alloc_uuid in self._active_allocation:
            alloc_uuid = uuid.uuid4().hex
            logger.warning(f"detected duplicate allocation uuid during creation")

        self._pending_allocation = (alloc_uuid, None, {"memory": memory, "cores": cores, "uid": uid})

        return alloc_uuid
    
    def adjust_allocation(self, alloc_uuid: str, new_memory: int, new_cores: int) -> str:
        assert isinstance(alloc_uuid, str), "allocation uuid needs to be a string"
        assert isinstance(new_memory, int), "new_memory needs to be an integer"
        assert isinstance(new_cores, int), "new_cores needs to be an integer"

        if not alloc_uuid in self._active_allocation:
            raise AllocationUUIDInvalidError(f"could not find active allocation with uuid '{alloc_uuid}'")

        if new_memory < self.min_memory or new_cores < self.min_cores:
            raise InvalidResourceRequestError(f"specify at least {self.min_cores} cores and {self.min_memory} bytes for the resource request")

        delta_mem = new_memory - self._active_allocation[alloc_uuid]["memory"]
        delta_cores = new_cores - self._active_allocation[alloc_uuid]["cores"]

        # if the delta is 0 or negative, we can ignore the check as giving back is always possible and not needing more is also not an issue
        if delta_cores > 0 and delta_cores > self._available_cores:
            raise InsufficientResourcesError(f"{self._available_cores} available cores are insufficient to accomodate increase by {delta_cores} cores for allocation")

        if delta_mem > 0 and delta_mem > self._available_memory:
            raise InsufficientResourcesError(f"{self._available_memory} available bytes are insufficient to accomodate increase by {delta_mem} bytes for allocation")

        if not self._pending_allocation is None:
            raise TransactionOngoingError(f"there is currently a transaction ongoing, try again in a few seconds. this likely indicates that a lock is missing somewhere, as the critical section should not be interruptible")

        current_allocation = self._active_allocation[alloc_uuid]
        new_allocation = {"memory": new_memory, "cores": new_cores, "uid": current_allocation["uid"]}
        self._pending_allocation = (alloc_uuid, current_allocation, new_allocation)

        return alloc_uuid

    def force_release_allocation(self, alloc_uuid: str) -> str:
        assert isinstance(alloc_uuid, str), "allocation uuid needs to be a string"

        if not alloc_uuid in self._active_allocation:
            raise NoAllocationWithUUIDError(f"Could not find allocation with given UUID '{alloc_uuid}'")

        alloc = self._active_allocation[alloc_uuid]
        uid, cores, memory = alloc["uid"], alloc["cores"], alloc["memory"]

        self._available_cores += cores
        self._available_memory += memory

        popped_alloc_uuid = self._active_allocation.pop(alloc_uuid, None)
        popped_uid = self._user_to_alloc_map.pop(uid, None)
        if popped_alloc_uuid is None or popped_uid is None:
            raise InternalStateError(f"tried to remove allocation after logout, but some state was missing: removed allocation uuid '{alloc_uuid}' and uid '{popped_uid}'")

        return alloc_uuid

    def release_allocation(self, alloc_uuid: str) -> str:
        assert isinstance(alloc_uuid, str), "allocation uuid needs to be a string"

        if not alloc_uuid in self._active_allocation:
            raise NoAllocationWithUUIDError(f"Could not find allocation with given UUID '{alloc_uuid}'")

        if not self._pending_allocation is None:
            raise TransactionOngoingError(f"there is currently a transaction ongoing, try again in a few seconds. this likely indicates that a lock is missing somewhere, as the critical section should not be interruptible")

        alloc = self._active_allocation[alloc_uuid]
        self._pending_allocation = (alloc_uuid, alloc, None)

        return alloc_uuid

class UnrecoverableError(Exception):
    ...

async def uid_is_logged_in(bus: dbus_fast.aio.MessageBus, uid: int) -> bool:
    assert isinstance(uid, int), f"uid arguments needs to be an integer, but got type '{type(uid)}' instead"

    active_users_response = await bus.call(
        dbus_fast.Message(
            destination="org.freedesktop.login1",
            path="/org/freedesktop/login1",
            interface="org.freedesktop.login1.Manager",
            member="ListUsers",
            body=[]
        )
    )
    if active_users_response.message_type == dbus_fast.constants.MessageType.ERROR:
        raise RuntimeError(f"received error when tryin got get logged-in users: {active_users_response.body}")
    return uid in active_users_response.body[0]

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
    assert isinstance(memory, int), f"memory needs to be an integer, but got '{type(memory)}' instead"
    assert isinstance(cores, int), f"cores needs to be an integer, but got '{type(cores)}' instead"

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

def parse_varargs(varargs: list[tuple[str, dbus_fast.Variant]], args_of_interest: dict[str, str]) -> dict[str, Any]:
    if len(varargs) == 0:
        return {}

    result = {}
    for k, v in varargs:
        if k in args_of_interest:
            actual_signature = v.signature
            desired_signature = args_of_interest[k]
            if actual_signature != desired_signature:
                raise ValueError(f"signature for '{k}' was '{actual_signature}', but expected '{desired_signature}'")

            result[k] = v.value

    return result

def debug_log_entry_exit_sync(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        logger.debug(f"entering function '{f.__name__}'")
        res = f(*args, **kwargs)
        logger.debug(f"exiting function '{f.__name__}'")
        return res
    
    return decorated

def debug_log_entry_exit_async(f):
    @wraps(f)
    async def decorated(*args, **kwargs):
        logger.debug(f"entering function '{f.__name__}'")
        res = await f(*args, **kwargs)
        logger.debug(f"exiting function '{f.__name__}'")
        return res
    
    return decorated

async def auth_handler(
    operation: str,
    rbac: RBAC,
    rc: ResourceCounter,
    bus: dbus_fast.aio.MessageBus,
    msg: dbus_fast.Message,
    handler: Callable[[ResourceCounter, dbus_fast.aio.MessageBus, dbus_fast.Message, int, int], Awaitable],
    kwargs_index: Optional[int] = None
):
    error = False
    error_type = None
    error_message = None

    caller = str(msg.sender)

    caller_uid = None
    try:
        caller_uid = await get_user_uid(bus=bus, caller=caller)
    except Exception as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
        error_message = f"could not get uid for caller '{caller}': {str(e)}"

        logger.exception(error_message)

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

    varargs = None
    if not kwargs_index is None:
        assert isinstance(msg.body, list), "message body needs to be a list"
        assert isinstance(kwargs_index, int), "kwargs_index needs to be an int"
        assert kwargs_index < len(msg.body), f"kwargs_index needs to be an int and within bounds of the message's body: len(body) = {len(msg.body)}, kwargs_index = {kwargs_index}"

        msg_kwargs = msg.body[kwargs_index]

        try:
            varargs = parse_varargs(varargs=msg_kwargs, args_of_interest={"target_uid": "t"})
        except ValueError as e:
            error = True
            error_type = dbus_fast.constants.ErrorType.INVALID_ARGS
            error_message = str(e)
        except Exception as e:
            error = True
            error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
            error_message = str(e)

            logger.exception(e)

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

    target_uid = None
    if not varargs is None:
        if "target_uid" in varargs and varargs["target_uid"] != caller_uid:
            required_roles = RESGUARD_OP_REQUIRED_ROLES[operation]["other"]
            target_uid = varargs["target_uid"]
        else:
            required_roles = RESGUARD_OP_REQUIRED_ROLES[operation]["self"]
            target_uid = caller_uid
    else:
        required_roles = RESGUARD_OP_REQUIRED_ROLES[operation]["self"]
        target_uid = caller_uid

    try:
        user_has_roles = [rbac.user_has_permission(caller_uid, role) for role in required_roles]
        user_has_all_roles = all(user_has_roles)

        if not user_has_all_roles:
            error = True
            error_type = dbus_fast.constants.ErrorType.ACCESS_DENIED
            error_message = f"user '{caller_uid}' does not have required roles: '{', '.join(role for role, has_role in zip(required_roles, user_has_roles) if not has_role)}'"
    except UserDoesNotExistError as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.ACCESS_DENIED
        error_message = f"user '{caller_uid}' does not have any RBAC roles"
    except Exception as e:
        error = True
        error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
        error_message = str(e)

        logger.exception(e)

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
    
    return await handler(rc, bus, msg, caller_uid, target_uid)

@debug_log_entry_exit_async
async def handle_create_allocation(rc: ResourceCounter, bus: dbus_fast.aio.MessageBus, msg: dbus_fast.Message, caller_uid: int, target_uid: int):
    error = False
    error_type = None
    error_message = None

    memory, cores, _ = msg.body # this is safe since dbus enforces schema on messages

    # critical section in which we rely on constant internal state of the ResourceCounter
    async with rc.lock:
        try:
            target_is_logged_in = await uid_is_logged_in(bus, target_uid)
        except Exception as e:
            error_message = str(e)
            logger.exception(error_message)
            ret_msg = dbus_fast.Message.new_error(
                msg,
                error_name=dbus_fast.constants.ErrorType.INTERNAL_ERROR,
                error_text=error_message
            )
            await bus.send(ret_msg)
            return

        if not target_is_logged_in:
            ret_msg = dbus_fast.Message.new_error(
                msg,
                error_name=dbus_fast.constants.ErrorType.CLIENT_ERROR,
                error_text=f"trying to create allocation for user '{target_uid}' is not possible because they are not logged in"
            )
            await bus.send(ret_msg)
            return

        if not rc.get_allocation(target_uid) is None:
            ret_msg = dbus_fast.Message.new_error(
                msg,
                error_name=dbus_fast.constants.ErrorType.CLIENT_ERROR,
                error_text=f"user '{target_uid}' already has an existing allocation"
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

        alloc_uuid = None
        try:
            alloc_uuid = rc.create_allocation(uid=target_uid, memory=memory, cores=cores)
        except InsufficientResourcesError as e:
            error = True
            error_type = dbus_fast.constants.ErrorType.LIMITS_EXCEEDED
            error_message = str(e)
        except UserHasExistingAllocationError as e:
            error = True
            error_type = dbus_fast.constants.ErrorType.CLIENT_ERROR
            error_message = str(e)
        except TransactionOngoingError as e:
            error = True
            error_type = ResguardError.TRANSACTION_ONGOING
            error_message = str(e)

            # log this as it means we forgot to acquire a lock somewhere
            logger.exception(error_message)
        except Exception as e:
            error = True
            error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
            error_message = str(e)

            logger.exception(error_message)

        if error or alloc_uuid is None:
            rc.abort()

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
            await adjust_slice(bus, target_uid, memory, cores)
        except Exception as e:
            error = True
            error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
            error_message = str(e)

            logger.exception(error_message)

        if error:
            rc.abort()

            assert not error_message is None, "error message needs to be set before exiting"
            assert not error_type is None, "error type needs to be set before exiting"
            ret_msg = dbus_fast.Message.new_error(
                msg,
                error_name=error_type,
                error_text=error_message
            )
            await bus.send(ret_msg)
            return

        rc.commit()

    logger.info(f"user '{caller_uid}' created an allocation for user '{target_uid}' with {memory} bytes memory and {cores} CPUs")
    ret_msg = dbus_fast.Message.new_method_return(
        msg,
        signature="s",
        body=[alloc_uuid]
    )
    await bus.send(ret_msg)
    return

@debug_log_entry_exit_async
async def handle_adjust_allocation(rc: ResourceCounter, bus: dbus_fast.aio.MessageBus, msg: dbus_fast.Message, caller_uid: int, target_uid: int):
    error = False
    error_type = None
    error_message = None

    alloc_uuid, new_memory, new_cores, _ = msg.body

    # critical section in which we rely on constant internal state of the ResourceCounter
    async with rc.lock:
        if not rc.allocation_exists(alloc_uuid=alloc_uuid):
            ret_msg = dbus_fast.Message.new_error(
                msg,
                error_name=dbus_fast.constants.ErrorType.INVALID_ARGS,
                error_text=f"allocation with uuid '{alloc_uuid}' does not exist"
            )
            await bus.send(ret_msg)
            return

        if not rc.user_owns_allocation(uid=target_uid, alloc_uuid=alloc_uuid):
            ret_msg = dbus_fast.Message.new_error(
                msg,
                error_name=dbus_fast.constants.ErrorType.INVALID_ARGS,
                error_text=f"user '{target_uid}' does not own allocation '{alloc_uuid}'"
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
        except TransactionOngoingError as e:
            error = True
            error_type = ResguardError.TRANSACTION_ONGOING
            error_message = str(e)

            # log this as it means we forgot to acquire a lock somewhere
            logger.exception(error_message)
        except Exception as e:
            error = True
            error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
            error_message = "internal service error during allocation adjustment"

            logger.exception(error_message)
        
        if error:
            rc.abort()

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
            await adjust_slice(bus, target_uid, memory=new_memory, cores=new_cores)
        except Exception as e:
            error = True
            error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
            error_message = "internal service error during slice adjustment"

            logger.exception(error_message)

        if error:
            rc.abort()

            assert not error_message is None, "error message needs to be set before exiting"
            assert not error_type is None, "error type needs to be set before exiting"
            ret_msg = dbus_fast.Message.new_error(
                msg,
                error_name=error_type,
                error_text=error_message
            )
            await bus.send(ret_msg)
            return

        rc.commit()

    logger.info(f"user '{caller_uid}' adjusted an allocation for user '{target_uid}' to {new_memory} bytes memory and {new_cores} CPUs")
    ret_msg = dbus_fast.Message.new_method_return(
        msg,
        signature="s",
        body=[alloc_uuid]
    )
    await bus.send(ret_msg)
    return

@debug_log_entry_exit_async
async def handle_release_allocation(rc: ResourceCounter, bus: dbus_fast.aio.MessageBus, msg: dbus_fast.Message, caller_uid: int, target_uid: int):
    error = None
    error_type = None
    error_message = None

    alloc_uuid, _ = msg.body

    # critical section in which we rely on constant internal state of the ResourceCounter
    async with rc.lock:
        if not rc.allocation_exists(alloc_uuid=alloc_uuid):
            ret_msg = dbus_fast.Message.new_error(
                msg,
                error_name=dbus_fast.constants.ErrorType.INVALID_ARGS,
                error_text=f"given allocation uuid '{alloc_uuid}' does not exist"
            )
            await bus.send(ret_msg)
            return

        if not rc.user_owns_allocation(uid=target_uid, alloc_uuid=alloc_uuid):
            ret_msg = dbus_fast.Message.new_error(
                msg,
                error_name=dbus_fast.constants.ErrorType.INVALID_ARGS,
                error_text=f"user '{target_uid}' does not own allocation '{alloc_uuid}'"
            )
            await bus.send(ret_msg)
            return

        try:
            _ = rc.release_allocation(alloc_uuid=alloc_uuid)
        except NoAllocationWithUUIDError:
            error = True
            error_type = dbus_fast.constants.ErrorType.INVALID_ARGS
            error_message = "did not find allocation with given UUID to release"
        except TransactionOngoingError:
            error = True
            error_type = ResguardError.TRANSACTION_ONGOING
            error_message = f"could not release allocation as there is a transaction ongoing right now, so try again in a few seconds"

            # log this as it means we forgot to acquire a lock somewhere
            logger.exception(error_message)
        except Exception as e:
            error = True
            error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
            error_message = str(e)

            logger.exception(error_message)

        if error:
            rc.abort()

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
            await reset_slice(bus, uid=target_uid)
        except Exception as e:
            error = True
            error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
            error_message = f"internal error during slice adjustment: {str(e)}"

            logger.exception(error_message)

        if error:
            rc.abort()

            assert not error_message is None, "error message needs to be set before exiting"
            assert not error_type is None, "error type needs to be set before exiting"
            ret_msg = dbus_fast.Message.new_error(
                msg,
                error_name=error_type,
                error_text=error_message
            )
            await bus.send(ret_msg)
            return

        rc.commit()

    logger.info(f"user '{caller_uid}' released an allocation for user '{target_uid}'")
    ret_msg = dbus_fast.Message.new_method_return(
        msg,
        signature="s",
        body=[alloc_uuid]
    )
    await bus.send(ret_msg)
    return

@debug_log_entry_exit_async
async def handle_get_allocation(rc: ResourceCounter, bus: dbus_fast.aio.MessageBus, msg: dbus_fast.Message, caller_uid: int, target_uid: int):
    error = None
    error_type = None
    error_message = None

    allocation = None
    async with rc.lock:
        try:
            allocation = rc.get_allocation(uid=target_uid)
        except Exception as e:
            # we only expect get_allocation to throw InternalStateError, but we guard against all cases right away
            # to be safe, as the other case would be entirely redundant from a code perspective
            error = True
            error_type = dbus_fast.constants.ErrorType.INTERNAL_ERROR
            error_message = str(e)

            logger.exception(error_message)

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

    if allocation is None:
        ret_msg = dbus_fast.Message.new_error(
            msg,
            error_name=ResguardError.NO_ALLOCATION_FOUND,
            error_text=f"no active allocation found for user '{target_uid}'"
        )
        await bus.send(ret_msg)
        return

    logger.info(f"user '{caller_uid}' requested allocation information for user '{target_uid}'")
    ret_msg = dbus_fast.Message.new_method_return(
        msg,
        signature="tstq",
        body=[*allocation]
    )
    await bus.send(ret_msg)
    return

@debug_log_entry_exit_async
async def handle_get_available_resources(rc: ResourceCounter, bus: dbus_fast.aio.MessageBus, msg: dbus_fast.Message, caller_uid: int, target_uid: int):
    async with rc.lock:
        available_cores = max(rc.get_available_cores(), 0)
        available_memory = max(rc.get_available_memory(), 0)

    logger.info(f"user '{caller_uid}' requested information on available resources")
    ret_msg = dbus_fast.Message.new_method_return(
        msg,
        signature="tq",
        body=[available_memory, available_cores]
    )
    await bus.send(ret_msg)
    return

def check_task_return(future: asyncio.Task, msg: dbus_fast.Message):
    if not future.done():
        raise RuntimeError(f"Received pending future in add_done_callback handler")

    try:
        _ = future.result()
    except Exception as e:
        raise UnrecoverableError(f"unrecoverable error occured during request handling. request message was:\ndestination={msg.destination}\npath={msg.path}\ninterface={msg.interface}\nmember={msg.member}\nbody={msg.body}") from e

def service_msg_handler(state: dict[str, Any], msg: dbus_fast.Message):
    rbac: RBAC = state["rbac"]
    rc: ResourceCounter = state["rc"]
    bus: dbus_fast.aio.MessageBus = state["bus"]

    return_code = False
    if (msg.interface == RESGUARD_MANAGER_INTERFACE_NAME and msg.message_type == dbus_fast.MessageType.METHOD_CALL):
        match msg.member:
            case 'CreateAllocation':
                asyncio.create_task(
                    auth_handler(
                        msg.member,
                        rbac=rbac,
                        rc=rc,
                        bus=bus,
                        msg=msg,
                        handler=handle_create_allocation,
                        kwargs_index=2
                    )
                ).add_done_callback(partial(check_task_return, msg=msg))
                return_code = True
            case 'AdjustAllocation':
                asyncio.create_task(
                    auth_handler(
                        msg.member,
                        rbac=rbac,
                        rc=rc,
                        bus=bus,
                        msg=msg,
                        handler=handle_adjust_allocation,
                        kwargs_index=3
                    )
                ).add_done_callback(partial(check_task_return, msg=msg))
                return_code = True
            case 'ReleaseAllocation':
                asyncio.create_task(
                    auth_handler(
                        msg.member,
                        rbac=rbac,
                        rc=rc,
                        bus=bus,
                        msg=msg,
                        handler=handle_release_allocation,
                        kwargs_index=1
                    )
                ).add_done_callback(partial(check_task_return, msg=msg))
                return_code = True
            case 'GetAllocation':
                asyncio.create_task(
                    auth_handler(
                        msg.member,
                        rbac=rbac,
                        rc=rc,
                        bus=bus,
                        msg=msg,
                        handler=handle_get_allocation,
                        kwargs_index=0
                    )
                ).add_done_callback(partial(check_task_return, msg=msg))
                return_code = True
            case 'GetAvailableResources':
                asyncio.create_task(
                    auth_handler(
                        msg.member,
                        rbac=rbac,
                        rc=rc,
                        bus=bus,
                        msg=msg,
                        handler=handle_get_available_resources,
                        kwargs_index=None
                    )
                ).add_done_callback(partial(check_task_return, msg=msg))
                return_code = True
            case _:
                return_code = False

    return return_code

@debug_log_entry_exit_async
async def handle_user_login(rc: ResourceCounter, rbac: RBAC, bus: dbus_fast.aio.MessageBus, msg: dbus_fast.Message):
    uid, _ = msg.body
    if not rbac.user_is_resource_controlled(uid):
        logger.debug(f"ignoring login event for user '{uid}'")
        return

    # Even though force_create_allocation will bypass any transaction scheme on the ResourceCounter, the internal
    # state may still change due to another concurrent call being scheduled as the dbus message in adjust_slice
    # has to be awaited. to keep the internal state consistent, we acquire the lock here so we can execute
    # the critical section without the state changing in the meantime
    # we also crash a lot quicker here, as any error means that internal state may be corrupt and would defeat
    # the purpose of having resguard run at all, so we crash such that no user can adjust anything before they
    # ask an admin to fix it
    # TODO: do we really want this? is there any other way to let the user know?
    async with rc.lock:
        try:
            existing_alloc = rc.get_allocation(uid)
        except Exception as e:
            error_message = str(e)
            logger.exception(error_message)
            raise UnrecoverableError(error_message) from e

        if not existing_alloc is None:
            logger.warning(f"user '{uid}' already had an existing session after login, indicating that the logout event was never emitted. is this a bug in systemd/logind?")
            _, alloc_uuid, _, _ = existing_alloc

            try:
                rc.force_release_allocation(alloc_uuid=alloc_uuid)
            except Exception as e:
                error_message = f"failed to forcefully release existing allocation '{alloc_uuid}' for user '{uid}' during login"
                logger.exception(error_message)
                raise UnrecoverableError(error_message) from e

        try:
            _ = rc.force_create_allocation(uid=uid, memory=rc.default_memory, cores=rc.default_cores)
        except UserHasExistingAllocationError:
            logger.warning(f"user '{uid}' had an existing allocation after login, indicating that the previous session was not killed")
        except Exception as e:
            error_message = f"error during resource allocation for user '{uid}' during login: {str(e)}"
            logger.exception(error_message)
            raise UnrecoverableError(error_message) from e
    
        try:
            await adjust_slice(bus=bus, uid=uid, memory=rc.default_memory, cores=rc.default_cores)
        except Exception as e:
            error_message = f"error during slice adjustment for user '{uid}' during login: {str(e)}"
            logger.exception(error_message)
            raise UnrecoverableError(error_message) from e

    logger.info(f"created new allocation for user '{uid}' with {rc.default_memory} bytes of memory and {rc.default_cores} CPUs during login")
    return

@debug_log_entry_exit_async
async def handle_user_logout(rc: ResourceCounter, rbac: RBAC, bus: dbus_fast.aio.MessageBus, msg: dbus_fast.Message):
    uid, _ = msg.body
    if not rbac.user_is_resource_controlled(uid):
        logger.debug(f"ignoring logout event for user '{uid}'")
        return

    # even though force_release_allocation does not use a transaction for committing the new data,
    # we want to await any other ongoing transaction in the ResourceCounter class. the logout function may be triggered while awaiting
    # another concurrent call for another function that interacts with the ResourceCounter class. by first acquiring the lock, we can make sure
    # that the internal state is correct
    async with rc.lock:
        try:
            user_allocation = rc.get_allocation(uid)
        except Exception as e:
            error_message = f"error when trying to get existing allocation for user '{uid}'"
            logger.exception(error_message)
            raise UnrecoverableError(error_message) from e

        if user_allocation is None:
            return

        # there are a couple of cases when not setting the slice to some value here can lead to unexpected results:
        #   - lingering is enabled for some users: their sessions will always remain active, so the resources of running processes will never be lowered
        #   - KillUserProcesses is not set: processes like a screen session will remain after logout, so if the user has some intensive processes running, their resources will not be accounted for
        # Since we warn against both those cases during startup, this is all we can do to guarantee correct behavior. if both of those values are properly set,
        # the session should always go away fully and resource accounting should be correct
        try:
            _ = rc.force_release_allocation(user_allocation[1])
        except Exception as e:
            error_message = f"error during resource release for user '{uid}' during logout:\n{str(e)}"
            logger.exception(error_message)
            raise UnrecoverableError(error_message) from e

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
                asyncio.create_task(handle_user_login(rc, rbac, bus, msg)).add_done_callback(partial(check_task_return, msg=msg))
                return_code = True
            case "UserRemoved":
                asyncio.create_task(handle_user_logout(rc, rbac, bus, msg)).add_done_callback(partial(check_task_return, msg=msg))
                return_code = True
            case _:
                return_code = False

    return return_code

@debug_log_entry_exit_sync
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

async def check_kill_user_processes_is_set(bus: dbus_fast.aio.MessageBus):
    try:
        response = await bus.call(
            dbus_fast.Message(
                destination="org.freedesktop.login1",
                path="/org/freedesktop/login1",
                interface="org.freedesktop.DBus.Properties",
                member="Get",
                signature="ss",
                body=["org.freedesktop.login1.Manager", "KillUserProcesses"]
            )
        )
    except Exception as e:
        raise RuntimeError("Could not read value of KillUserProcesses during startup") from e

    return response.body[0].value

async def recover_existing_allocations_after_start(controlled_uids: list[int], rc: ResourceCounter, bus: dbus_fast.aio.MessageBus) -> int:
    try:
        active_users_response = await bus.call(
            dbus_fast.Message(
                destination="org.freedesktop.login1",
                path="/org/freedesktop/login1",
                interface="org.freedesktop.login1.Manager",
                member="ListUsers",
                body=[]
            )
        )
    except Exception as e:
        raise RuntimeError("could not get active users on system") from e

    controlled_active_uids = [elem[0] for elem in active_users_response.body[0] if elem[0] in controlled_uids]

    if len(controlled_active_uids) == 0:
        return 0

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
        msg: dbus_fast.Message = fut.result()
        if msg.message_type == dbus_fast.constants.MessageType.ERROR:
            raise RuntimeError(f"Could not get slice information for user '{uid}': {msg.body[0]}")

        result_value = msg.body[0].value

        if not uid in user_resources:
            user_resources[uid] = {}
        if resource_type == "memory":
            user_resources[uid]["memory"] = result_value if result_value != SYSTEMD_MEMORY_INFINITY else None
        if resource_type == "cpu":
            user_resources[uid]["cpu"] = int(result_value / 1_000_000) if result_value != SYSTEMD_CPU_INFINITY else None

    async with rc.lock:
        for uid, resources in user_resources.items():
            memory_present = "memory" in resources
            cpu_present = "cpu" in resources
            if not (memory_present and cpu_present):
                raise RuntimeError(f"not all resources detected in daemon response: {', '.join([name for name, present in zip(["cpu", "memory"], [cpu_present, memory_present]) if not present])}")

            # If either value (or both) are None, meaning they are unset, we allocate the default
            if resources["memory"] is None or resources["cpu"] is None:
                try:
                    await adjust_slice(bus=bus, uid=uid, memory=rc.default_memory, cores=rc.default_cores)
                except Exception as e:
                    raise RuntimeError(f"failed to set default allocation for user '{uid}' after daemon start")
                _ = rc.force_create_allocation(uid=uid, memory=rc.default_memory, cores=rc.default_cores)
            else:
                # we want to immitate the system state, so if there is overallocation after a restart, that is what it is..
                _ = rc.force_create_allocation(uid=uid, memory=resources["memory"], cores=resources["cpu"])

    return len(controlled_active_uids)

class CleanupManager(object):
    def __init__(self, objects: Optional[dict[str, Any]] = None, handlers: Optional[dict[str, Callable[[Any], None]]] = None) -> None:
        self._objects = {}
        self._handlers = {}

        if objects is None and handlers is None:
            return
        if (objects is None) != (handlers is None):
            raise ValueError(f"need to supply either no arguments or both objects and handlers")

        assert not objects is None and not handlers is None, "unreachable"

        for k, v in objects.items():
            if not k in handlers:
                raise ValueError(f"no handler for object '{k}' found")
            self.register_object(object_name=k, object_instance=v, handler=handlers[k])

    def register_object(self, object_name: str, object_instance: Any, handler: Callable[[Any], None]) -> None:
        if object_name in self._objects:
            raise ValueError(f"object '{object_name}' is already registered")
        if not callable(handler):
            raise ValueError(f"supplied handler is not a callable")

        self._objects[object_name] = object_instance
        self._handlers[object_name] = handler

    def cleanup(self, object_name: str):
        if not object_name in self._objects:
            raise ValueError(f"object '{object_name}' is not in registered objects for cleanup")

        self._handlers[object_name](self._objects[object_name])

    def cleanup_all(self):
        if len(self._objects) == 0:
            return

        for k in self._objects.keys():
            self.cleanup(k)

@debug_log_entry_exit_sync
def cleanup_bus(bus: dbus_fast.aio.MessageBus):
    bus.disconnect()

async def main(cm: CleanupManager):
    logger.info("resguard daemon starting...")

    argparser = argparse.ArgumentParser(
        prog="resguard",
        description="resguard is a daemon to manage computational resources on multi-user workstations using a per-user allocation scheme"
    )
    argparser.add_argument("-c", "--config", required=True)

    args = argparser.parse_args()
    config = read_config(args.config)
    logger.info(f"read config from '{args.config}'")

    rc = ResourceCounter(
        min_memory=config.min_memory, min_cores=config.min_cores,
        max_memory=config.max_memory, max_cores=config.max_cores,
        default_memory=config.default_memory, default_cores=config.default_cores
    )

    bus = dbus_fast.aio.MessageBus(bus_type=dbus_fast.BusType.SYSTEM)

    rbac = RBAC()
    for uid in config.user_permissions.keys():
        rbac.add_user(uid=uid, is_resource_controlled=uid in config.controlled_users)
    for uid, permissions in config.user_permissions.items():
        rbac.set_user_permissions(uid, permissions=permissions)

    state = {"rc": rc, "rbac": rbac, "bus": bus}

    cm.register_object("bus", bus, cleanup_bus)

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
    logger.info("connected to system bus")

    try:
        user_login_match_rule = f"type='signal',sender='org.freedesktop.login1',interface='org.freedesktop.login1.Manager',member='UserNew',path='/org/freedesktop/login1'"
        await add_match_rule(bus, user_login_match_rule)
        
        user_logout_match_rule = f"type='signal',sender='org.freedesktop.login1',interface='org.freedesktop.login1.Manager',member='UserRemoved',path='/org/freedesktop/login1'"
        await add_match_rule(bus, user_logout_match_rule)
    except Exception as e:
        raise RuntimeError("could not attach user login and logout signals") from e

    kill_processes_set = await check_kill_user_processes_is_set(bus)
    if not kill_processes_set:
        logger.error(f"KillUserProcesses is not set in /etc/systemd/logind.conf! Resource accounting will be wrong when users log out but their proccesses remain active")
        raise RuntimeError("KillUserProcesses is not enabled on virtual machine!")

    try:
        num_allocated_uids = await recover_existing_allocations_after_start(controlled_uids=config.controlled_users, rc=rc, bus=bus)
    except Exception as e:
        raise RuntimeError(f"could not get existing allocations after restart") from e
    logger.info(f"recovered limits for {num_allocated_uids} users")

    logger.info("initialization procedure complete")
    await bus.wait_for_disconnect()

if __name__ == "__main__":
    cm = CleanupManager()
    try:
        asyncio.run(main(cm))
    except KeyboardInterrupt:
        logger.info("detected keyboard interrupt, triggering shutdown")
        cm.cleanup_all()
        sys.exit(0)