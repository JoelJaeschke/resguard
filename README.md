# Resguard Resource Manager
The problem that Resguard tries to solve is sharing resources on a compute node that is used by multiple users simultaneously. It achieves this by keeping track of user-requested resources and only allows allocation changes by users when sufficient resources from a configurable pool are available.

# Installation
For an installation guide, see `INSTALL.md` and the respective files in `install/`.

# How it works
Resguard is a daemon that starts on system startup and continuously monitors new users logging in or out of the system. When a new user logs in and he/she is resources-controlled, meaning that they are listed as a UID for which resource limits are enforced, they will get a default allocation. This default allocation should be enough such that they can run a terminal session and maybe do easy tasks like text editing, but it should prohibit them from taking a large chunk of resourcse from the system.
They can request an increase in their allocation through a CLI interface, which will increase the amount of resources they can use, but only up to the limits with which Resguard is configured during startup.
When they log out (and lingering is disabled), Resguard will notice that and release their allocation back to the pool of available resources, such that other users can start using their resources.
Resguard enforces these limits through systemd on the respective `user-$uid.slice`, which uses cgroupsv2. In general, Resguard heavily relies on systemd for various tasks, such as `logind` for tracking user login/logout.