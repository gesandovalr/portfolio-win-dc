locals {
  cloud_init_user_data = {
    preserve_hostname = false
    manage_etc_hosts  = true

    users = [
      {
        name        = "administrator"
        groups      = "Administrators"
        pass        = "Password@123!"
        ssh_authorized_keys = [
          var.vm_ssh_public_key
        ]
      }
    ]

    #ssh_pwauth   = false
    #disable_root = true

        write_files = [
      {
        path        = "C:\\ProgramData\\ssh\\administrators_authorized_keys"
        content     = var.vm_ssh_public_key
      }
    ]

    runcmd = [
      "icacls.exe \"C:\\ProgramData\\ssh\\administrators_authorized_keys\" /inheritance:r",
      "icacls.exe \"C:\\ProgramData\\ssh\\administrators_authorized_keys\" /grant \"*S-1-5-32-544:F\"",
      "icacls.exe \"C:\\ProgramData\\ssh\\administrators_authorized_keys\" /grant \"SYSTEM:F\"",
    ]
  }
  
  vm_mac_addresses = {
    for index, key in sort(keys(var.VMS)) :
    key => format(
      "52:54:00:10:10:%02x",
      index + 10
    )
  }
}

resource "libvirt_cloudinit_disk" "commoninit" {
  for_each = var.VMS

  name = "${each.key}-cloudinit"

  meta_data = yamlencode({
    instance-id    = each.key
    local-hostname = each.value.name
  })

  user_data = "#cloud-config\n${yamlencode(merge(
    local.cloud_init_user_data,
    {
      hostname = each.value.name
      fqdn     = "${each.value.name}.${var.vm_domain_name}"
    }
  ))}"

network_config = yamlencode({
  version = 1

  config = [
    {
      type        = "physical"
      name        = "LAN"
      mac_address = local.vm_mac_addresses[each.key]

      subnets = [
        {
          type    = "static"
          address = each.value.ipv4_add_nic

          netmask = (
            each.value.netmask == "24" ? "255.255.255.0" :
            each.value.netmask == "16" ? "255.255.0.0" :
            each.value.netmask == "8"  ? "255.0.0.0" :
            each.value.netmask
          )

          gateway = var.vm_gateway

          dns_nameservers = [
            "10.20.10.10",
            "10.20.10.11"
          ]

          dns_search = [
            var.vm_domain_name
          ]
        }
      ]
    }
  ]
})
}

resource "libvirt_volume" "cloudinit_iso" {
  for_each = var.VMS

  name = "${each.key}-cloudinit.iso"
  pool = var.vm_pool_name

  create = {
    content = {
      url = libvirt_cloudinit_disk.commoninit[each.key].path
    }
  }

  target = {
    permissions = {
      owner = "1000"
      group = "1000"
      mode  = "0644"
    }
  }

  depends_on = [
    libvirt_cloudinit_disk.commoninit
  ]
}