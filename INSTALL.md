# Installation
---
The tool expects to be installed at `/opt/src/resguard`. If you want to install it to a different location, change the files in the `install` folder accordingly. A Python virtual environment with `dbus-fast` is required in order to run the `resguard` daemon and CLI. The following steps detail how to setup the daemon from scratch.

### Acquire the sources
Acquire the source files from GitHub and clone them into `/opt/src` by running
```bash
$ mkdir -p /opt/src
$ cd /opt/src
$ git clone https://github.com/JoelJaeschke/resguard
$ cd resguard
```

Once done, create a new virtual environment using
```bash
$ python3 -m venv venv
$ source venv/bin/activate
$ pip install dbus-fast
```

### Enable the SystemD service
Once the enviroment is created, proceed to setup all the service files by running:
```bash
$ cp install/com.resguard.Resguard1.conf /usr/share/dbus-1/system.d/com.resguard.Resguard1.conf
$ cp install/com.resguard.Resguard1.service /usr/share/dbus-1/system-services/com.resguard.Resguard1.service
$ cp install/dbus-com.resguard.Resguard1.service /etc/systemd/system/dbus-com.resguard.Resguard1.service
```

Note again that if you installed the sources to a different destination, adjust the paths in these files accordingly before copying them. Next, enable and start the `resguard` service, so that it always launches at boot by running:
```bash
$ systemctl enable dbus-com.resguard.Resguard1.service
$ systemctl start dbus-com.resguard.Resguard1.service
```

### Optional: Create a shortcut file for the CLI
To avoid users having to type out the full path all the time, you can use the file `install/rgcli` to create a shortcut:
```bash
$ chmod a+rx install/rgcli 
$ chmod go-w install/rgcli
$ cp install/rgcli /usr/bin/rgcli
```

### Miscellaneous setup
`resguard` expects KillUserProccesses to be set in [logind.conf](https://www.freedesktop.org/software/systemd/man/latest/logind.conf.html) to be set. To do so, edit the file most likely located at `/etc/systemd/logind.conf`. An example is illustrated here:
```
[Login]
KillUserProcesses=yes
KillOnlyUsers=user1,user2,user3
KillExcludeUsers=root,user
```
Using this configuration, all processes for users `user1`, `user2` and `user3` will be killed once they logout, except if they enable lingering by running `loginctl enable-linger`. Users `root` and `user` will be excluded and can have processes running even after kill their session. Adjust this to match your preferences. It is important to note that all users that are resource-controlled by `resguard` should have their processes killed once they logout in order for the resource accounting to work properly. The daemon will refuse to start if `KillUserProcesses` is not set to true.


