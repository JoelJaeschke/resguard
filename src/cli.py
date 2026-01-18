import sys
import asyncio
import argparse
import dataclasses
import dbus_fast
import dbus_fast.aio

from typing import Optional, Union, Any, Callable

from daemon import string_to_bytes

def dict_to_table(data: dict[str, Any]) -> str:
    tot_length = 0
    for k, v in data.items():
        tot_length += max(len(str(k)), len(str(v)))
        tot_length += 2
    tot_length += (len(data) + 1)

    ret_string = ""
    ret_string += "┌" + "─" * (tot_length - 2) + "┐\n"

    ret_string += "│"
    for k, v in data.items():
        elem_length = max(len(str(k)), len(str(v)))
        key_padded = f" {k: >{elem_length}} "
        ret_string += key_padded
        ret_string += "│"
    ret_string += "\n"

    ret_string += "│" + "─" * (tot_length - 2) + "│\n"

    ret_string += "│"
    for k, v in data.items():
        elem_length = max(len(str(k)), len(str(v)))
        val_padded = f" {v: >{elem_length}} "
        ret_string += val_padded
        ret_string += "│"
    ret_string += "\n"
    
    ret_string += "└" + "─" * (tot_length - 2) + "┘"

    return ret_string

def int_to_memory(val: int, unit: str) -> str:
    units_pretty = {"kb": "KB", "kib": "KiB", "mb": "MB", "mib": "MiB", "gb": "GB", "gib": "GiB", "tb": "TB", "tib": "TiB"}
    units = {
        "kb": 1000,
        "kib": 1024,
        "mb": 1000 * 1000,
        "mib": 1024 * 1024,
        "gb": 1000 * 1000 * 1000,
        "gib": 1024 * 1024 * 1024,
        "tb": 1000 * 1000 * 1000 * 1000,
        "tib": 1024 * 1024 * 1024 * 1024,
    }
    assert unit.lower() in units, f"unit string '{unit}' is invalid, allowed are: {', '.join(units.keys())}"

    modifier = units[unit.lower()]
    return f"{val / modifier:.1f} {units_pretty[unit.lower()]}"

def get_closest_memory_unit(val: int) -> str:
    if val < (1000 * 1000):
        return "kb"
    elif val < (1000 * 1000 * 1000):
        return "mb"
    elif val < (1000 * 1000 * 1000 * 1000):
        return "gb"
    else:
        return "tb"

# https://stackoverflow.com/questions/13423540/argparse-subparser-hide-metavar-in-command-listing
# This hack allows to remove the annoying line listing all subcommands in curly braces
class SubcommandHelpFormatter(argparse.RawDescriptionHelpFormatter):
    def _format_action(self, action):
        parts = super(argparse.RawDescriptionHelpFormatter, self)._format_action(action)
        if action.nargs == argparse.PARSER:
            parts = "\n".join(parts.split("\n")[1:])
        return parts

def create_parser() -> argparse.ArgumentParser:
    global_parser = argparse.ArgumentParser(formatter_class=SubcommandHelpFormatter)
    subcommands_parser = global_parser.add_subparsers(title="Commands", required=True, dest="command")

    create_parser = subcommands_parser.add_parser(name="create", help="Create a new allocation")
    create_parser.add_argument("-m", "--memory", action="store", required=True, help="Amount of memory for the new allocation, specified as string with suffix (e.g. 3GiB) or number of bytes")
    create_parser.add_argument("-c", "--cores", action="store", required=True, help="Number of CPU cores for the new allocation, specified as positive integer")
    create_parser.add_argument("-t", "--targetuid", action="store", required=False, help="The target UID for which to create the allocation")

    adjust_parser = subcommands_parser.add_parser(name="adjust", help="Adjust an existing allocation")
    adjust_parser.add_argument("-a", "--allocation", action="store", required=True, help="UUID of the allocation, can be acquired by calling 'get-allocation' for example")
    adjust_parser.add_argument("-m", "--memory", action="store", required=True, help="Amount of memory for the new allocation, specified as string with suffix (e.g. 3GiB) or number of bytes")
    adjust_parser.add_argument("-c", "--cores", action="store", required=True, help="Number of CPU cores for the new allocation, specified as positive integer")
    adjust_parser.add_argument("-t", "--targetuid", action="store", required=False, help="The target UID for which to adjust the allocation")

    release_parser = subcommands_parser.add_parser(name="release", help="Release an existing allocation")
    release_parser.add_argument("-a", "--allocation", action="store", required=True, help="UUID of the allocation, can be acquired by calling 'get-allocation' for example")
    release_parser.add_argument("-t", "--targetuid", action="store", required=False, help="The target UID for which to create the allocation")

    getalloc_parser = subcommands_parser.add_parser(name="list-allocation", help="List the existing allocation and available resources on the system")
    getalloc_parser.add_argument("-t", "--targetuid", action="store", required=False, help="The target UID for which to list the allocation")

    getavailable_parser = subcommands_parser.add_parser(name="list-available", help="List currently available resources on the system")

    return global_parser

def parse_memory_or_exit(val: str) -> int:
    try:
        memory = string_to_bytes(val)
    except Exception:
        print(f"Could not parse supplied value for memory: {val}", file=sys.stderr)
        sys.exit(1)

    if memory <= 0:
        print(f"value for 'memory' argument needs to be larger than 0, got '{memory}' instead", file=sys.stderr)
        sys.exit(1)

    return memory

def parse_cpu_or_exit(val: str) -> int:
    try:
        cores = int(val)
    except Exception:
        print(f"Could not parse supplied value for cores: {val}", file=sys.stderr)
        sys.exit(1)

    if cores <= 0:
        print(f"Value for 'cores' argument needs to be larger than 0, got '{cores}' instead", file=sys.stderr)
        sys.exit(1)
    if cores > 65536:
        print(f"Value for 'cores' arguments needs to be smaller than 65536, but got '{cores}' instead", file=sys.stderr)
        sys.exit(1)
        
    return cores

def parse_allocation_uuid_or_exit(val: str) -> str:
    return val

def parse_target_uid_or_exit(val: str) -> int:
    try:
        uid = int(val)
    except Exception:
        print(f"Could not parse supplied non-null value for target UID to integer: {val}", file=sys.stderr)
        sys.exit(1)

    return uid

def parse_argparse_args_to_call(args: argparse.Namespace, key_parsers: dict[str, Callable[[str], Any]], key_required: dict[str, bool], key_map: dict[str, str], return_class):
    parsed_keys = {}
    for key, parser in key_parsers.items():
        is_required = key_required.get(key, None)
        if is_required is None:
            raise ValueError(f"key '{key}' was provided for parsing, but did not have a matching value in the key_required dictionary")
        
        if is_required and not key in args:
            raise ValueError(f"key '{key}' was marked as required, but was not part of passed argument namespace")

        key_val = getattr(args, key)
        target_key = key_map[key]
        if not is_required and key_val is None:
            parsed_keys[target_key] = None
        else:
            parsed_keys[target_key] = parser(getattr(args, key))

    return return_class(**parsed_keys)

@dataclasses.dataclass
class CreateCall:
    memory: int
    cores: int
    target_uid: Optional[int]

@dataclasses.dataclass
class AdjustCall:
    allocation_uuid: str
    memory: int
    cores: int
    target_uid: Optional[int]

@dataclasses.dataclass
class ReleaseCall:
    allocation_uuid: str
    target_uid: Optional[int]

@dataclasses.dataclass
class ListAllocationCall:
    target_uid: Optional[int]

@dataclasses.dataclass
class ListAvailableCall:
    ...

async def main():
    parser = create_parser()
    args = parser.parse_args()
    command = args.command

    call: Optional[Union[CreateCall, AdjustCall, ReleaseCall, ListAllocationCall, ListAvailableCall]] = None
    match command:
        case "create":
            call = parse_argparse_args_to_call(
                args,
                key_parsers={"memory": parse_memory_or_exit, "cores": parse_cpu_or_exit, "targetuid": parse_target_uid_or_exit},
                key_required={"memory": True, "cores": True, "targetuid": False},
                key_map={"memory": "memory", "cores": "cores", "targetuid": "target_uid"},
                return_class=CreateCall
            )
        case "adjust":
            call = parse_argparse_args_to_call(
                args,
                key_parsers={"allocation": parse_allocation_uuid_or_exit, "memory": parse_memory_or_exit, "cores": parse_cpu_or_exit, "targetuid": parse_target_uid_or_exit},
                key_required={"allocation": True, "memory": True, "cores": True, "targetuid": False},
                key_map={"allocation": "allocation_uuid", "memory": "memory", "cores": "cores", "targetuid": "target_uid"},
                return_class=AdjustCall
            )
        case "release":
            call = parse_argparse_args_to_call(
                args,
                key_parsers={"allocation": parse_allocation_uuid_or_exit,"targetuid": parse_target_uid_or_exit},
                key_required={"allocation": True, "targetuid": False},
                key_map={"allocation": "allocation_uuid","targetuid": "target_uid"},
                return_class=ReleaseCall
            )
        case "list-allocation":
            call = parse_argparse_args_to_call(
                args,
                key_parsers={"targetuid": parse_target_uid_or_exit},
                key_required={"targetuid": False},
                key_map={"targetuid": "target_uid"},
                return_class=ListAllocationCall
            )
        case "list-available":
            call = parse_argparse_args_to_call(
                args,
                key_parsers={},
                key_required={},
                key_map={},
                return_class=ListAvailableCall
            )
        case _:
            print(f"invalid argument '{command}' received", file=sys.stderr)
            sys.exit(1)

    assert not call is None, "unreachable condition"

    try:
        bus = await dbus_fast.aio.MessageBus(bus_type=dbus_fast.BusType.SYSTEM).connect()
    except Exception as e:
        print(f"Could not connect to system message bus!\nDBUS error: {str(e)}", file=sys.stderr)
        sys.exit(1)

    try:
        introspection = await bus.introspect('com.resguard.Resguard1', '/com/resguard/Resguard1')
        proxy_object = bus.get_proxy_object('com.resguard.Resguard1', '/com/resguard/Resguard1', introspection)
        interface = proxy_object.get_interface('com.resguard.Resguard1.Manager')
    except Exception as e:
        print(f"Could not get Resguard interface on message bus, is it running?\nDBUS error: {str(e)}", file=sys.stderr)
        sys.exit(1)

    try:
        match call:
            case CreateCall(memory=memory, cores=cores, target_uid=target_uid):
                try:
                    if not target_uid is None:
                        daemon_response = await interface.call_create_allocation(memory, cores, [("target_uid", dbus_fast.Variant("t", int(target_uid)))]) # type: ignore
                    else:
                        daemon_response = await interface.call_create_allocation(memory, cores, []) # type: ignore
                except dbus_fast.DBusError as e:
                    match e.type:
                        case dbus_fast.constants.ErrorType.ACCESS_DENIED:
                            print(f"Call to adjust allocation failed!\nAccess error: {str(e)}", file=sys.stderr)
                            sys.exit(1)
                        case dbus_fast.constants.ErrorType.INVALID_ARGS:
                            print(f"Call to adjsut allocation failed!\nInvalid arguments: {str(e)}", file=sys.stderr)
                            sys.exit(1)
                        case dbus_fast.constants.ErrorType.CLIENT_ERROR:
                            print(f"Call to create allocation failed, user may already have an existing allocation or they are not logged in\nError: {str(e)}", file=sys.stderr)
                            sys.exit(1)
                        case dbus_fast.constants.ErrorType.LIMITS_EXCEEDED:
                            print(f"Call to adjust allocation failed!\nSystem limits exceeded: {str(e)}", file=sys.stderr)
                            sys.exit(1)
                        case dbus_fast.constants.ErrorType.INTERNAL_ERROR, "com.resguard.Resguard1.Error.TransactionOngoing":
                            print(f"Call to adjust allocation failed!\nDaemon error: {str(e)}\n\nPlease contact a system administrator!", file=sys.stderr)
                            sys.exit(1)
                        case _:
                            print(f"Call to get allocation failed!\nError: {str(e)}")
                            sys.exit(1)
            case AdjustCall(allocation_uuid=alloc_uuid, memory=memory, cores=cores, target_uid=target_uid):
                try:
                    if not target_uid is None:
                        daemon_response = await interface.call_adjust_allocation(alloc_uuid, memory, cores, [("target_uid", dbus_fast.Variant("t", int(target_uid)))]) # type: ignore
                    else:
                        daemon_response = await interface.call_adjust_allocation(alloc_uuid, memory, cores, []) # type: ignore
                except dbus_fast.DBusError as e:
                    match e.type:
                        case dbus_fast.constants.ErrorType.ACCESS_DENIED:
                            print(f"Call to adjust allocation failed!\nAccess error: {str(e)}", file=sys.stderr)
                            sys.exit(1)
                        case dbus_fast.constants.ErrorType.INVALID_ARGS:
                            print(f"Call to adjsut allocation failed!\nInvalid arguments: {str(e)}", file=sys.stderr)
                            sys.exit(1)
                        case dbus_fast.constants.ErrorType.LIMITS_EXCEEDED:
                            print(f"Call to adjust allocation failed!\nSystem limits exceeded: {str(e)}", file=sys.stderr)
                            sys.exit(1)
                        case dbus_fast.constants.ErrorType.INTERNAL_ERROR, "com.resguard.Resguard1.Error.TransactionOngoing":
                            print(f"Call to adjust allocation failed!\nDaemon error: {str(e)}\n\nPlease contact a system administrator!", file=sys.stderr)
                            sys.exit(1)
                        case _:
                            print(f"Call to get allocation failed!\nError: {str(e)}")
                            sys.exit(1)
            case ReleaseCall(allocation_uuid=alloc_uuid, target_uid=target_uid):
                try:
                    if not target_uid is None:
                        daemon_response = await interface.call_release_allocation(alloc_uuid, [("target_uid", dbus_fast.Variant("t", int(target_uid)))]) # type: ignore
                    else:
                        daemon_response = await interface.call_release_allocation(alloc_uuid, []) # type: ignore
                except dbus_fast.DBusError as e:
                    match e.type:
                        case dbus_fast.constants.ErrorType.ACCESS_DENIED:
                            print(f"Call to release allocation failed!\nAccess error: {str(e)}", file=sys.stderr)
                            sys.exit(1)
                        case dbus_fast.constants.ErrorType.INVALID_ARGS:
                            print(f"Call to release allocation failed!\nInvalid arguments: {str(e)}", file=sys.stderr)
                            sys.exit(1)
                        case dbus_fast.constants.ErrorType.INTERNAL_ERROR, "com.resguard.Resguard1.Error.TransactionOngoing":
                            print(f"Call to release allocation failed!\nDaemon error: {str(e)}\n\nPlease contact a system administrator!", file=sys.stderr)
                            sys.exit(1)
                        case _:
                            print(f"Call to get allocation failed!\nError: {str(e)}")
                            sys.exit(1)
            case ListAllocationCall(target_uid=target_uid):
                try:
                    try:
                        available_memory, available_cores = await interface.call_get_available_resources() # type: ignore
                    except dbus_fast.DBusError as e:
                        match e.type:
                            case dbus_fast.constants.ErrorType.ACCESS_DENIED:
                                print(f"Call to get available resources failed!\nAccess error: {str(e)}", file=sys.stderr)
                                sys.exit(1)
                            case dbus_fast.constants.ErrorType.INTERNAL_ERROR:
                                print(f"Call to get available resources failed!\nDaemon error: {str(e)}\n\nPlease contact a system administrator!", file=sys.stderr)
                                sys.exit(1)
                            case _:
                                print(f"Call to get allocation failed!\nError: {str(e)}")
                                sys.exit(1)

                    if not target_uid is None:
                        uid, allocation_uuid, memory, cores = await interface.call_get_allocation([("target_uid", dbus_fast.Variant("t", int(target_uid)))]) # type: ignore
                    else:
                        uid, allocation_uuid, memory, cores = await interface.call_get_allocation([]) # type: ignore
                except dbus_fast.DBusError as e:
                    match e.type:
                        case dbus_fast.constants.ErrorType.ACCESS_DENIED:
                            print(f"Call to get allocation failed!\nAccess error: {str(e)}", file=sys.stderr)
                            sys.exit(1)
                        case dbus_fast.constants.ErrorType.INTERNAL_ERROR:
                            print(f"Call to get allocation failed!\nDaemon error: {str(e)}\n\nPlease contact a system administrator!", file=sys.stderr)
                            sys.exit(1)
                        case "com.resguard.Resguard1.Error.NoAllocationFound":
                            print(f"User does not have an active allocation!")
                            sys.exit(1)
                        case _:
                            print(f"Call to get allocation failed!\nError: {str(e)}")
                            sys.exit(1)

                table_string = dict_to_table({
                    "uid": uid,
                    "allocation_uuid": allocation_uuid,
                    "memory": int_to_memory(memory, get_closest_memory_unit(memory)),
                    "cores": cores,
                    "available_memory": int_to_memory(available_memory, get_closest_memory_unit(available_memory)),
                    "available_cores": available_cores
                })
                print(table_string)
            case ListAvailableCall():
                try:
                    available_memory, available_cores = await interface.call_get_available_resources() # type: ignore
                except dbus_fast.DBusError as e:
                    match e.type:
                        case dbus_fast.constants.ErrorType.ACCESS_DENIED:
                            print(f"Call to get available resources failed!\nAccess error: {str(e)}", file=sys.stderr)
                            sys.exit(1)
                        case dbus_fast.constants.ErrorType.INTERNAL_ERROR:
                            print(f"Call to get available resources failed!\nDaemon error: {str(e)}\n\nPlease contact a system administrator!", file=sys.stderr)
                            sys.exit(1)
                        case _:
                            print(f"Call to get allocation failed!\nError: {str(e)}")
                            sys.exit(1)

                table_string = dict_to_table({
                    "available_memory": int_to_memory(available_memory, get_closest_memory_unit(available_memory)),
                    "available_cores": available_cores
                })
                print(table_string)
            case _:
                raise RuntimeError("detected invalid call in CLI")
    finally:
        bus.disconnect()

    sys.exit(0)

if __name__ == "__main__":
    asyncio.run(main())