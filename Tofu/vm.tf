resource "libvirt_domain" "virtual_machines" {
  for_each = var.VMS

  name        = each.value.name
  type        = "kvm"
  memory      = each.value.memory
  memory_unit = "MiB"
  vcpu        = each.value.vcpu

  features = {
    acpi = true
  }

  os = {
    type         = "hvm"
    type_arch    = "x86_64"
    type_machine = "q35"

    loader          = "/usr/share/OVMF/OVMF_CODE_4M.fd"
    loader_type     = "pflash"
    loader_readonly = "yes"

    nv_ram = {
      nv_ram   = "/var/lib/libvirt/qemu/nvram/${each.value.name}_VARS.fd"
      template = "/usr/share/OVMF/OVMF_VARS_4M.fd"
    }
  }

  cpu = {
    mode = "host-passthrough"
  }

  devices = {
    serials = [
      {
        type = "pty"

        target = {
          port = 0
        }
      }
    ]

    disks = [
      {
        source = {
          volume = {
            pool   = var.vm_pool_name
            volume = libvirt_volume.vm_disk[each.key].name
          }
        }

        target = {
          dev = "vda"
          bus = "virtio"
        }

        device = "disk"

        driver = {
          name = "qemu"
          type = "qcow2"
        }

        boot = {
          order = 1
        }
      },

      {
        device = "cdrom"

        source = {
          volume = {
            pool   = var.vm_pool_name
            volume = libvirt_volume.cloudinit_iso[each.key].name
          }
        }

        target = {
          dev = "sda"
          bus = "sata"
        }
      }
    ]

interfaces = [
  {
    model = {
      type = "virtio"
    }

    mac = {
      address = local.vm_mac_addresses[each.key]
    }

    source = {
      network = {
        network = var.vm_network_name
      }
    }
  }
]

    graphics = [
      {
        vnc = {
          listen = "127.0.0.1"
        }
      }
    ]

    videos = [
      {
        model = {
          type    = "virtio"
          heads   = 1
          primary = "yes"
        }
      }
    ]
  }

  running   = true
  autostart = false

  depends_on = [
    libvirt_volume.vm_disk,
    libvirt_volume.cloudinit_iso
  ]
}