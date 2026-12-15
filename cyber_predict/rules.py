"""Catálogo de regras de risco — pesos versionados e auditáveis.

Mudar um peso é mudar o modelo: incremente RULESET_VERSION e registre o
motivo no CHANGELOG. Cada regra liga um sinal observável a uma técnica
provável do MITRE ATT&CK, a uma função do NIST CSF 2.0 e a uma ação prática.
"""

RULESET_VERSION = "1.0.0"
# sinal -> (título, peso, categoria, MITRE, NIST, ação, horizonte em dias)
RULES = {
 "mfa_absent": ("MFA ausente em contas críticas", 18, "identidade", "T1078 Valid Accounts", "PR.AA", "Ativar MFA em e-mail, VPN e contas administrativas", 30),
 "password_reuse": ("Reutilização de senhas", 12, "identidade", "T1110 Brute Force", "PR.AA", "Gerenciador de senhas + troca das críticas", 30),
 "shared_admin": ("Conta administrativa compartilhada", 12, "identidade", "T1078 Valid Accounts", "PR.AC", "Contas individuais com privilégio mínimo", 30),
 "kev_exposed": ("CVE explorada (CISA KEV) exposta", 18, "exposicao", "T1190 Exploit Public-Facing Application", "ID.RA / PR.PS", "Patch imediato ou retirar exposição", 30),
 "patch_delayed": ("Patch atrasado >30 dias", 10, "exposicao", "T1190 Exploit Public-Facing Application", "PR.PS", "Janela de patch mensal com SLA", 60),
 "admin_port_open": ("Porta administrativa aberta à internet", 14, "exposicao", "T1133 External Remote Services", "PR.AC", "Fechar porta; acesso só via VPN com MFA", 30),
 "backup_untested": ("Backup nunca testado", 14, "recuperacao", "T1490 Inhibit System Recovery", "RC.RP", "Teste de restauração documentado", 30),
 "backup_local_only": ("Backup só local", 10, "recuperacao", "T1486 Data Encrypted for Impact", "RC.RP", "Cópia offline/imutável (regra 3-2-1)", 60),
 "no_ir_plan": ("Sem plano de resposta a incidentes", 8, "recuperacao", "—", "RS.MA", "Plano de 1 página: quem decide, quem chama, ordem", 60),
 "no_phishing_training": ("Sem treinamento anti-phishing", 8, "pessoas", "T1566 Phishing", "PR.AT", "Treinamento curto + simulação ética", 90),
 "phishing_click_recent": ("Clique recente em phishing", 10, "pessoas", "T1566 Phishing", "DE.CM", "Revisar conta, trocar senha, ativar MFA", 30),
 "no_asset_inventory": ("Sem inventário de ativos", 8, "governanca", "—", "ID.AM", "Inventário mínimo: dono, sistema, exposição", 90),
 "no_security_owner": ("Sem responsável por segurança", 6, "governanca", "—", "GV.RR", "Nomear responsável e rotina mensal", 90),
}
