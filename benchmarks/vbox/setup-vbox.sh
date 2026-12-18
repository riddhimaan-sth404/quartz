#!/usr/bin/env bash
# Provision the VirtualBox benchmark VM with VBoxManage.
#
# The VM boots the Quartz live ISO, has the benchmark shared folder mounted,
# and logs the guest serial console to /tmp/quartz-bench-serial.log.
#
# Usage: setup-vbox.sh [path-to-quartz.iso]
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
vm=${QUARTZ_BENCH_VM:-QuartzBench}
iso=${1:-${QUARTZ_ISO:-/home/admin/Projects/quartz-workspace/iso-fixed3/Quartz-0.1.0-beta-20261218-x86_64.iso}}
vm_dir=${QUARTZ_VM_DIR:-$HOME/VirtualBox VMs/$vm}
vdi="$vm_dir/$vm.vdi"

if VBoxManage list vms | grep -q "\"$vm\""; then
    echo "VM $vm already registered"
else
    VBoxManage createvm --name "$vm" --ostype ArchLinux_64 --register
    VBoxManage modifyvm "$vm" \
        --memory 8192 --cpus 4 --vram 128 --graphicscontroller vmsvga \
        --nic1 nat --audio-driver none --usb off \
        --boot1 dvd --boot2 disk --boot3 none --boot4 none
    mkdir -p "$vm_dir"
    VBoxManage createmedium disk --filename "$vdi" --size 40960 --variant Standard
    VBoxManage storagectl "$vm" --name SATA --add sata --controller IntelAhci --portcount 4
    VBoxManage storageattach "$vm" --storagectl SATA --port 0 --device 0 \
        --type hdd --medium "$vdi"
    VBoxManage sharedfolder add "$vm" --name bench --hostpath "$repo/benchmarks" --automount
    VBoxManage modifyvm "$vm" --uart1 0x3F8 4 --uartmode1 file /tmp/quartz-bench-serial.log
fi

if [ -f "$iso" ]; then
    VBoxManage storageattach "$vm" --storagectl SATA --port 1 --device 0 \
        --type dvddrive --medium "$iso"
    echo "Attached ISO: $iso"
else
    echo "No ISO at $iso; pass one as the first argument." >&2
fi

cat <<EOF

VM '$vm' is configured (8 GiB RAM, 4 vCPU, NAT, shared folder 'bench',
serial log /tmp/quartz-bench-serial.log).

Headless boot + screenshot:
  VBoxManage startvm $vm --type headless
  sleep 120
  VBoxManage controlvm $vm screenshotpng /tmp/quartz-bench-screen.png
  VBoxManage controlvm $vm poweroff

Inside the live environment, the benchmark is available at /media/sf_bench or
via the shared folder mount, and can be run with:

  sudo /media/sf_bench/run-benchmark.sh
EOF
