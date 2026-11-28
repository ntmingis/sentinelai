# Local Ollama — network set-up for the OWNER (D-072, D-077)

Claude does not run any step here: they change VMware networking, a Windows service binding and the Windows firewall,
which need the owner (D-075). Design approved in D-077: host-only network VMnet1 (`192.168.56.0/24`), Ollama listens
**only** on `192.168.56.1:11434` (never `0.0.0.0`), the firewall admits only `192.168.56.0/24`. SentinelAI can only
reach exactly `http://192.168.56.1:11434` (code allowlist in `sentinelai/llm_local.py`).

Sources opened 2026-11-14: Ollama FAQ (https://docs.ollama.com/faq): default bind `127.0.0.1:11434`; on Windows set
`OLLAMA_HOST` under "Edit environment variables for your account", quit Ollama first, start it again afterwards.
Ollama API (`docs/api.md`): `/api/version`, `/api/tags` (model `digest`), `/api/chat`.
Not verified by Claude: the exact Ollama version on the host ("0.40.16" as given) and the model tag `qwen3:8b`.

## 1. VMware — add a host-only adapter to the Ubuntu VM (VM powered off or hot-add)
1. VMware → Edit → Virtual Network Editor: check that **VMnet1** is "Host-only" with subnet `192.168.56.0`, mask
   `255.255.255.0`, and that the Windows adapter "VMware Network Adapter VMnet1" has `192.168.56.1`.
2. VM → Settings → Add… → Network Adapter → **Custom: VMnet1 (Host-only)**. Keep the existing NAT adapter unchanged.
3. Boot Ubuntu, then (no sudo needed to look): `ip -br addr`
   Expected: a new interface (e.g. `ens37`) with an address in `192.168.56.0/24` if VMnet1 DHCP is on.
   If it has no address, the netplan change below needs sudo (owner):
   ```
   # /etc/netplan/60-hostonly.yaml   (replace ens37 with the new interface name)
   network:
     version: 2
     ethernets:
       ens37:
         dhcp4: true
   ```
   `sudo netplan apply` → `ip -br addr` shows the address.

## 2. Windows — make Ollama listen on the host-only address only
1. Quit Ollama from the task-bar icon.
2. Settings → search "environment variables" → **Edit environment variables for your account** → New:
   `OLLAMA_HOST` = `192.168.56.1:11434` → OK.
3. Start Ollama from the Start menu.
4. Check (PowerShell): `netstat -ano | findstr 11434`
   Expected: `TCP    192.168.56.1:11434    0.0.0.0:0    LISTENING`. There must be **no** `0.0.0.0:11434` line.
   Trade-off: Windows programs that used `127.0.0.1:11434` must now use `192.168.56.1:11434`.

## 3. Windows firewall — admit only the host-only subnet (PowerShell as Administrator)
```
New-NetFirewallRule -DisplayName "Ollama host-only (SentinelAI D-077)" -Direction Inbound -Action Allow `
  -Protocol TCP -LocalPort 11434 -LocalAddress 192.168.56.1 -RemoteAddress 192.168.56.0/24
Get-NetFirewallRule -DisplayName "Ollama host-only (SentinelAI D-077)" | Get-NetFirewallAddressFilter
```
Expected: `LocalAddress : 192.168.56.1`, `RemoteAddress : 192.168.56.0/255.255.255.0`.
Do not add rules for other profiles/addresses; do not allow `Any`.

## 4. Check from Ubuntu (no sudo)
```
curl -s --noproxy '*' --max-time 5 http://192.168.56.1:11434/api/version
curl -s --noproxy '*' --max-time 5 http://192.168.56.1:11434/api/tags | python3 -m json.tool | grep -E '"name"|"digest"|quantization'
cd sentinel && .venv/bin/python -m sentinelai.llm_local check
```
Expected: a JSON `{"version": "..."}`; the tags list shows `qwen3:8b` with digest
`500a1f067a9f782620b40bee6f7b0c89e17ae61f686b92c24933e4ca4b2b8b41` and `Q4_K_M`; the last command prints
`LLM-LOCAL: OK — server …, model qwen3:8b (…, Q4_K_M), digest pinned`.
If the tag or digest differs, do NOT edit the code: send the `/api/tags` lines; the pin in `config/llm_local.json`
is changed only with a DECISIONS entry.
Leak check (optional, from another LAN device if available): `http://<Windows Wi-Fi address>:11434/api/version` must
NOT answer.

## 5. Rollback
- Firewall: `Remove-NetFirewallRule -DisplayName "Ollama host-only (SentinelAI D-077)"`
- Ollama: quit Ollama, delete the `OLLAMA_HOST` user variable, start Ollama → `netstat` shows `127.0.0.1:11434` again.
- Ubuntu: `sudo rm /etc/netplan/60-hostonly.yaml && sudo netplan apply` (only if you created it).
- VMware: VM → Settings → remove the VMnet1 adapter.

After step 4 succeeds, tell Claude: the next session runs ONE smoke session against the model, then the
pre-registered pilot (dev tasks only; external APIs remain LOCKED).
