#!/usr/bin/env bash
# Provision the VirtualBox benchmark VM with VBoxManage.
#
# Every path is derived at runtime (VBoxManage's machine folder, the repo
# location) or supplied through QUARTZ_* variables; nothing is hardcoded to a
# user or host. The VM boots the Quartz live ISO when one is attached, has the
# benchmarks/ shared folder, and logs the guest serial console next to its disk.
#
# Usage: setup-vbox.sh [path-to-quartz.iso]
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
vm=${QUARTZ_BENCH_VM:-QuartzBench}
iso=${1:-${QUARTZ_ISO:-}}

vm_root=${QUARTZ_VM_ROOT:-$(VBoxManage list systemproperties 2>/dev/null |
    sed -n 's/^Default machine folder:[[:space:]]*//p')}
vm_root=${vm_root:-$HOME/VirtualBox VMs}
vm_dir=${QUARTZ_VM_DIR:-$vm_root/$vm}
vdi=$vm_dir/$vm.vdi
serial_log=${QUARTZ_VM_SERIAL_LOG:-$vm_dir/serial.log}
screenshot=${QUARTZ_VM_SCREENSHOT:-$vm_dir/screen.png}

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
fi

# Idempotent settings that do not depend on first creation.
VBoxManage modifyvm "$vm" --uart1 0x3F8 4 --uartmode1 file "$serial_log"
if ! VBoxManage showvminfo "$vm" --machinereadable |
    grep -q '^SharedFolderNameMachineMapping1="bench"'; then
    VBoxManage sharedfolder add "$vm" --name bench --hostpath "$repo/benchmarks" --automount
fi

if [ -n "$iso" ]; then
    [ -f "$iso" ] || {
        echo "ISO not found: $iso" >&2
        exit 1
    }
    VBoxManage storageattach "$vm" --storagectl SATA --port 1 --device 0 \
        --type dvddrive --medium "$iso"
    echo "Attached ISO: $iso"
else
    echo "No ISO given (first argument or QUARTZ_ISO); the VM will boot from disk." >&2
fi

cat <<EOF

VM '$vm' is configured (8 GiB RAM, 4 vCPU, NAT, shared folder 'bench',
serial log $serial_log).

Headless boot + screenshot:
  VBoxManage startvm $vm --type headless
  sleep 120
  VBoxManage controlvm $vm screenshotpng $screenshot
  VBoxManage controlvm $vm poweroff

Inside the live environment the benchmark is at /media/sf_bench and can be run
with:

  sudo /media/sf_bench/run-benchmark.sh
EOF
