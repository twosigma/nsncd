#!/bin/sh

# Copyright 2020-2023 Two Sigma Open Source, LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -ex

gcc -fPIC -shared -o ci/libnss_whatami.so.2 ci/libnss_whatami.c
if [ "${HAVE_SYSTEMD}" = "1" ]; then
    sudo cp ci/libnss_whatami.so.2 /lib
    sudo sed -i 's/\(passwd\|group\):/& whatami/' /etc/nsswitch.conf
    sudo apt install -y ./nsncd*.deb
else
    cp ci/libnss_whatami.so.2 /lib
    sed -i 's/\(passwd\|group\):/& whatami/' /etc/nsswitch.conf
    apt install -y ./nsncd*.deb
    /usr/lib/nsncd &
    NSNCD_PID=$!
    trap "kill $NSNCD_PID" EXIT
    sleep 1  # Give it a moment to start up
fi
getent passwd whatami | grep nsncd
getent initgroups am_i_nsncd | grep '100001.*100020'

if [ "${HAVE_SYSTEMD}" = "1" ]; then
    printf '[Socket]\nListenStream=/var/run/nscd/socket\nSocketMode=0666\n' | sudo tee /etc/systemd/system/nsncd.socket
    sudo mkdir -p /etc/systemd/system/nsncd.service.d
    printf '[Service]\nUser=root\nGroup=root\nEnvironment=NSNCD_USER=_nsncd\nCapabilityBoundingSet=CAP_SETUID CAP_SETGID\nAmbientCapabilities=CAP_SETUID CAP_SETGID\nRuntimeDirectoryPreserve=yes\n' | sudo tee /etc/systemd/system/nsncd.service.d/socket.conf
    sudo systemctl daemon-reload
    sudo systemctl stop nsncd.service
    sudo systemctl start nsncd.socket
    getent passwd whatami | grep nsncd
    systemctl is-active nsncd.service
    ps -o user= -C nsncd | grep _nsncd
    sudo journalctl -u nsncd.service | grep 'using socket passed by systemd'
fi
