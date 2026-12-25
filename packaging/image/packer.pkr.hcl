# G2 customer qcow2 (KVM). Host-side OVA/VHDX/raw export: export-appliance-formats.sh (W4-HW-b).
packer {
  required_version = ">= 1.9.0"
  required_plugins {
    qemu = {
      version = ">= 1.1.0"
      source  = "github.com/hashicorp/qemu"
    }
  }
}

variable "ubuntu_iso_url" {
  type        = string
  description = "Ubuntu 24.04 live-server ISO URL (file:// or https://)"
  default     = "https://releases.ubuntu.com/noble/ubuntu-24.04.5-live-server-amd64.iso"
}

variable "ubuntu_iso_checksum" {
  type        = string
  description = "SHA256 of ubuntu_iso_url (from releases.ubuntu.com/noble/SHA256SUMS)"
  default     = "sha256:97f3d7ffb032c3eb3b23d2c8be9cc76e60c2c1f2c0146ba5ba9fe01cafae0fd8"
}

variable "amastan_version" {
  type    = string
  default = "dev"
}

variable "image_dev" {
  type        = bool
  description = "Development watermark (not for customers)"
  default     = false
}

variable "ssh_policy" {
  type        = string
  description = "none|breakglass (default breakglass for v0)"
  default     = "breakglass"
}

variable "breakglass_pubkey_file" {
  type        = string
  description = "Vendor breakglass verify public key (IMAGE_BREAKGLASS_PUBKEY_FILE on build host)"
  default     = ""
}

variable "disk_size" {
  type        = string
  description = "Virtual disk of the image. Community is built at Setup's 150G disk floor (GlobalMinDiskGiB) so a minimum-size VM needs no resize; Lite passes its own size. The root grows on first boot."
  default     = "150G"
}

variable "community_token_file" {
  type        = string
  description = "Vendor-signed community-standard token (IMAGE_COMMUNITY_TOKEN_FILE on build host)"
  default     = ""
}

variable "bootstrap_luks_key" {
  type        = string
  sensitive   = true
  description = "Factory LUKS bootstrap key file (single-use; also copied into http_directory)"
  default     = ""
}

variable "git_ref" {
  type    = string
  default = ""
}

variable "amastan_payload_dir" {
  type        = string
  description = "Host directory uploaded to guest /var/lib/amastan-build/amastan-payload (binaries, licence token, breakglass pubkey)"
  default     = "packaging/image/artifacts/amastan-payload"
}

variable "amastan_image_bundle_dir" {
  type        = string
  description = "Host directory of docker save bundles uploaded to guest /var/lib/amastan-build/amastan-images"
  default     = "packaging/image/artifacts/images"
}

variable "amastan_source_archive" {
  type    = string
  default = ""
}

variable "vm_memory_mb" {
  type        = number
  description = "QEMU guest RAM for installer + provisioners"
  default     = 4096
}

variable "serial_log_path" {
  type        = string
  description = "QEMU -serial file target (under repo)"
  default     = "packaging/image/artifacts/serial.log"
}

variable "packer_output_directory" {
  type        = string
  description = "Packer QEMU output only (sibling to serial.log and amastan-source.tar.zst; Packer deletes this tree on -force)"
  default     = "packaging/image/artifacts/qcow2"
}

variable "efi_firmware_code" {
  type        = string
  description = "OVMF code flash (Ubuntu build hosts: /usr/share/OVMF/OVMF_CODE_4M.fd). Release Secure Boot: OVMF_CODE_4M.ms.fd"
  default     = "/usr/share/OVMF/OVMF_CODE_4M.fd"
}

variable "efi_firmware_vars" {
  type        = string
  description = "OVMF writable vars store (copy per build VM; use OVMF_VARS_4M.ms.fd with ms.fd code for Secure Boot)"
  default     = "/usr/share/OVMF/OVMF_VARS_4M.fd"
}

locals {
  packer_kernel_amastan_dev = var.image_dev ? " amastan.dev=1" : ""
  # The build VM uses QEMU user-mode networking (the -netdev in qemuargs). Inside it the host is
  # the user-net "host=" address; QEMU forwards guest connections to it to the host's loopback,
  # which is where Packer's HTTP server listens (http_bind_address). These are QEMU's own
  # defaults, written out so the -netdev and the boot command's seed URL share one value.
  # Do not use {{ .HTTPIP }} for the seed: with the loopback bind Packer fills it with
  # 127.0.0.1, the guest's own loopback (W1 proof build hung at the installer prompt).
  qemu_user_net  = "10.0.2.0/24"
  qemu_user_host = cidrhost(local.qemu_user_net, 2)
}

source "qemu" "amastan" {
  iso_url      = var.ubuntu_iso_url
  iso_checksum = var.ubuntu_iso_checksum

  cpu_model         = "host"
  disk_interface    = "virtio"
  disk_size         = var.disk_size
  format            = "qcow2"
  headless          = true
  machine_type      = "q35"
  efi_boot          = true
  efi_firmware_code = var.efi_firmware_code
  efi_firmware_vars = var.efi_firmware_vars
  memory            = var.vm_memory_mb
  qemuargs = [
    ["-m", "${var.vm_memory_mb}"],
    ["-smp", "4"],
    ["-serial", "file:${var.serial_log_path}"],
    # The plugin's default is "user,id=user.0,hostfwd=tcp::<port>-:22", which listens on
    # every host interface. Same netdev id (the default -device virtio-net,netdev=user.0
    # still applies), forward bound to loopback only; net/host are QEMU's defaults, explicit
    # because the boot command's seed URL uses local.qemu_user_host.
    ["-netdev", "user,id=user.0,net=${local.qemu_user_net},host=${local.qemu_user_host},hostfwd=tcp:127.0.0.1:{{ .SSHHostPort }}-:22"],
  ]
  accelerator      = "kvm"
  ssh_username     = "packer"
  ssh_password     = "packer"
  ssh_timeout      = "45m"
  shutdown_command = "echo 'packer' | sudo -S sh -c 'userdel -f -r packer 2>/dev/null || userdel -f packer; rm -rf /home/packer; shutdown -P now'"
  http_directory   = "packaging/image/http"
  # Serve the autoinstall seed and the bootstrap key on loopback only (default: all
  # interfaces). The guest reaches it at local.qemu_user_host (QEMU user networking), not at
  # the template's HTTPIP value, which is this bind address.
  http_bind_address   = "127.0.0.1"
  vm_name             = "amastan-${var.amastan_version}.qcow2"
  output_directory    = var.packer_output_directory
  use_default_display = false

  # UEFI (q35+OVMF): serial.log shows Tianocore banner, Ubuntu GRUB, then grub> after "c".
  # Subiquity over nocloud-net; console=ttyS0 -> packaging/image/artifacts/serial.log
  boot_wait         = "10s"
  boot_key_interval = "50ms"
  boot_command = [
    "<wait3s>",
    "c",
    "linux /casper/vmlinuz autoinstall ip=dhcp ipv6.disable=1 ds=nocloud-net\\;s=http://${local.qemu_user_host}:{{ .HTTPPort }}/ amastan.seed=http://${local.qemu_user_host}:{{ .HTTPPort }}/${local.packer_kernel_amastan_dev} console=ttyS0,115200n8 console=tty0 ---",
    "<enter><wait5s>",
    "initrd /casper/initrd",
    "<enter><wait>",
    "boot",
    "<enter>",
  ]
}

build {
  name    = "amastan-community-qcow2"
  sources = ["source.qemu.amastan"]

  # The installed OS mounts /tmp 2G with nodev,nosuid,noexec (W4-HW-d CIS layout). Build staging
  # therefore lives in /var/lib/amastan-build (exec allowed, room for the image bundles), created first
  # and owned by the build user for the uploads. Every shell step runs through bash, so Packer's own
  # script upload in /tmp is read, never executed. 99-sanitize deletes the staging directory.
  provisioner "shell" {
    execute_command = "echo 'packer' | sudo -S env {{ .Vars }} bash -eu '{{ .Path }}'"
    inline = [
      "install -d -m 0700 -o packer -g packer /var/lib/amastan-build /var/lib/amastan-build/amastan-payload /var/lib/amastan-build/amastan-images",
    ]
  }

  provisioner "file" {
    source      = var.amastan_source_archive
    destination = "/var/lib/amastan-build/amastan-source.tar.zst"
  }

  provisioner "file" {
    source      = "packaging/image/scripts/lib-provision.sh"
    destination = "/var/lib/amastan-build/lib-provision.sh"
  }

  # Docker engine pins for 00-install-docker.sh (runs before /opt/amastan is staged).
  provisioner "file" {
    source      = "packaging/image/docker-engine-versions.env"
    destination = "/var/lib/amastan-build/docker-engine-versions.env"
  }

  provisioner "file" {
    source      = "${var.amastan_payload_dir}/"
    destination = "/var/lib/amastan-build/amastan-payload"
  }

  provisioner "file" {
    source      = "${var.amastan_image_bundle_dir}/"
    destination = "/var/lib/amastan-build/amastan-images"
  }

  provisioner "shell" {
    execute_command = "echo 'packer' | sudo -S env {{ .Vars }} bash -eu '{{ .Path }}'"
    environment_vars = [
      "AMASTAN_IMAGE_BUILD=1",
      "AMASTAN_IMAGE_BUILD_ID=${var.git_ref}",
      "AMASTAN_VERSION=${var.amastan_version}",
      "AMASTAN_IMAGE_DEV=${var.image_dev}",
      "AMASTAN_SSH_POLICY=${var.ssh_policy}",
      "AMASTAN_GIT_REF=${var.git_ref}",
      "IMAGE_COMMUNITY_TOKEN_FILE=/var/lib/amastan-build/amastan-payload/community.token",
      "IMAGE_BREAKGLASS_PUBKEY_FILE=/var/lib/amastan-build/amastan-payload/vendor_breakglass_ed25519.pub",
      "AMASTAN_IMAGE_BUNDLE_DIR=/var/lib/amastan-build/amastan-images",
      "AMASTAN_SOURCE_ARCHIVE=/var/lib/amastan-build/amastan-source.tar.zst",
    ]
    scripts = [
      "packaging/image/scripts/000-image-build-mode.sh",
      "packaging/image/scripts/00-install-docker.sh",
      "packaging/image/scripts/02-stage-appliance-tag.sh",
      "packaging/image/scripts/00b-install-runsc.sh",
      "packaging/image/scripts/00c-install-cosign.sh",
      "packaging/image/scripts/015-build-amastan-cli.sh",
      "packaging/image/scripts/01-install-amastan-host.sh",
      "packaging/image/scripts/05-platform-support.sh",
      "packaging/image/scripts/04-harden-os.sh",
      "packaging/image/scripts/03-preload-images.sh",
      "packaging/image/scripts/99-sanitize.sh",
    ]
  }
}