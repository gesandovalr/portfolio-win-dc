# Define Values for pool name and path
vm_pool_name = "Virtual_Machines"
vm_pool_path = "/home/gesora/virtual_machines/VMs"
vm_base_template_name = "T-WS-2025-BASE.qcow2"
vm_base_image_path = "/home/gesora/Templates/T-WS-2025-BASE.qcow2"
vm_domain_name = "contoso.local"
vm_gateway = "10.20.10.1"
vm_ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEgInN0JnG0h1EtCcT/1cC+8mpQw6d1dpVku/f4pPP1K gesora@odin"

VMS = {
  LABDCTEST01 = {
    name         = "LABDCTEST01"
    memory       = 8192
    vcpu         = 4
    ipv4_add_nic = "10.20.10.10"
    netmask      = 24
  }

  LABDCTEST02 = {
    name         = "LABDCTEST02"
    memory       = 8192
    vcpu         = 4
    ipv4_add_nic = "10.20.10.11"
    netmask      = 24
  }

  LABFS01 = {
    name         = "LABFS01"
    memory       = 8192
    vcpu         = 4
    ipv4_add_nic = "10.20.10.12"
    netmask      = 24
  }
}