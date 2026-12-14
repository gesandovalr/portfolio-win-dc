terraform {
  required_providers {
    libvirt = {
      source = "dmacvicar/libvirt"
    }
  }
}

resource "terraform_data" "wait_for_ssh" {
  depends_on = [
    libvirt_domain.virtual_machines
  ]

  triggers_replace = [
    sha256(jsonencode(var.VMS))
  ]

provisioner "local-exec" {
  interpreter = ["/bin/bash", "-c"]

    command = <<-EOT
    set -euo pipefail

    TIMEOUT=1200
    INTERVAL=3

    check_port() {
      local ip="$1"
      local start=$SECONDS
      local elapsed=0

      echo "[$ip] Waiting for TCP port 22..."

      while (( elapsed < TIMEOUT )); do

        if nc -z -w 2 "$ip" 22 >/dev/null 2>&1; then
          elapsed=$((SECONDS - start))
          echo "[$ip] Port 22 OPEN after $${elapsed} seconds"
          return 0
        fi

        elapsed=$((SECONDS - start))
        sleep "$INTERVAL"
      done

      echo "[$ip] ERROR: Port 22 unavailable after $TIMEOUT seconds" >&2
      return 1
    }

    pids=()

    for ip in ${join(" ", [for vm in values(var.VMS) : vm.ipv4_add_nic])}; do
      check_port "$ip" &
      pids+=("$!")
    done

    result=0

    for pid in "$${pids[@]}"; do
      if ! wait "$pid"; then
        result=1
      fi
    done

    exit "$result"
  EOT
  }
}

resource "terraform_data" "run_ansible" {
  depends_on = [
    terraform_data.wait_for_ssh
  ]

  triggers_replace = [
    sha256(jsonencode(var.VMS)),
    filesha256("${path.module}/../Ansible/requirements.yml"),
    filesha256("${path.module}/../Ansible/main.yml")
  ]

    
   provisioner "local-exec" {
    
    interpreter = ["/bin/bash", "-c"]

    working_dir = "${path.module}/../Ansible"

    command = <<-EOT
      set -e

      echo "Installing Ansible collections..."

      ansible-galaxy collection install \
        -r ./requirements.yml \
        -p ./collections

      echo "Running Ansible playbook..."

      ANSIBLE_CONFIG=${path.module}/../Ansible/config/ansible.cfg \
      ansible-playbook \
        -i ./inventory.yml \
        ./main.yml
    EOT
  }
}