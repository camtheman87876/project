from toolkit import sshaudit
NAME = "SSH Config Auditor"; CATEGORY = "Defense"
DESCRIPTION = "Checks an sshd_config file for insecure settings (Linux/macOS)."
FIELDS = [{"name": "path", "label": "sshd_config path", "type": "file", "default": "/etc/ssh/sshd_config"}]

def run(path):
    f = sshaudit.audit_file(path)
    return "\n".join(f"{x['setting']}={x['value']}  ->  {x['advice']}" for x in f) or "No insecure settings found."
