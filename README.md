# IP Desk

Paste a list of IPv4 and IPv6 addresses, preview which ones qualify for a VirusTotal lookup, and export the results as CSV. The table shows engine verdicts, network owner, country and links to individual reports.

![IP Desk preview showing three public IPs ready for lookup and one private address skipped](docs/ip-desk.png)

**Try the preview without a key.** You only need a VirusTotal API key when you click **Check IPs**. Docker runs the Python server, so you don't need to install Python.

## Quick start

### 1. Get Docker and the project

Install [Docker with Compose](https://docs.docker.com/compose/install/) and start Docker Desktop or Docker Engine. On Windows, use Linux containers.

On GitHub, select **Code → Download ZIP** and extract the archive, or clone the repository with Git. Open a terminal in the folder containing `compose.yaml`. Run all commands below from that folder.

```sh
docker compose version
docker info
```

Check that the first command prints a version and the second shows a **Server** section. If Docker cannot connect, start the Docker engine and try again.

### 2. Create your settings file

Copy [`.env.example`](.env.example) to `.env`. Choose the command for your shell. Both preserve an existing file.

**Windows PowerShell**

```powershell
if (!(Test-Path .env)) { Copy-Item .env.example .env }
notepad .env
```

**macOS or Linux**

```sh
test -f .env || cp .env.example .env
nano .env
```

For live lookups, sign in to VirusTotal and copy [your API key](https://www.virustotal.com/gui/my-apikey). Paste it after the equals sign in `.env`. Leave the key blank for preview only.

```dotenv
VT_API_KEY=
VT_RPM=4
```

Save the file as `.env` in the same folder as `compose.yaml`. Leave the LAN settings commented out for now. Set `VT_RPM` to a positive whole number within your plan's requests-per-minute limit. Review [VirusTotal's API terms](https://docs.virustotal.com/reference/public-vs-premium-api) before using IP Desk for work.

### 3. Start IP Desk

```sh
docker compose up -d --build
docker compose ps
```

The first build downloads the Python image. Once `checker` is running, open **[http://127.0.0.1:8080](http://127.0.0.1:8080)** on the same computer. The local endpoint has no login. Keep it bound to loopback.

### 4. Try a batch

Paste this sample into **IP addresses**.

```text
8.8.8.8
8.8.8.8
192.168.1.1
invalid
```

The preview should show **1 public · 2 skipped**. IP Desk removes the duplicate, marks the private address as non-public and flags the invalid entry. Preview runs on your server and uses no VirusTotal quota.

With a key configured, select **Check IPs** to send the single public IP to VirusTotal. Only submit addresses you are allowed to share. A **Complete** row means the lookup succeeded. The verdict columns count engines, and a zero malicious count does not guarantee safety.

Select a completed IP to open its report. Use **Export CSV** before changing the input or refreshing the page, since results live in the current tab.

## Everyday use

- Paste up to 500 unique entries per batch, separated by whitespace, commas or semicolons.
- At the default rate, expect about 15 seconds between lookups. All tabs and users share the same server limit. IP Desk does not track daily quotas.
- **Stop** cancels pending work. A request already sent may count against your quota.

| Task | Command |
| --- | --- |
| Apply changes to `.env` | `docker compose up -d`, then refresh the page |
| Stop the app | `docker compose down` |
| Start again | `docker compose up -d` |
| Rebuild after a code update | `docker compose up -d --build` |
| Inspect recent server logs | `docker compose logs --tail=50 checker` |

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| No configuration file found | Open the terminal in the extracted folder containing `compose.yaml`. |
| Port 8080 is already in use | Change the mapping in `compose.yaml` to `127.0.0.1:8081:8080`, run `docker compose up -d` and open port 8081. |
| **Check IPs** is disabled | Check that the preview includes a public address and that the file is named `.env`, not `.env.txt`. Apply settings again. |
| **Check API key** or **Access denied** | Verify the key and your account's access to IP reports. The header only confirms a key was loaded. |
| **Quota reached** | Wait for your VirusTotal quota to reset before retrying. Check for other services sharing the same key. |

## Optional LAN access

For a trusted private network, enable the password-protected nginx HTTPS gateway. Keep it off the public internet.

1. In PowerShell 7.2 or newer run `./setup-lan.ps1 -Address 192.168.1.100`, substituting your host's private IPv4 address. This generates a one-year self-signed certificate and a random password. Running it again replaces both.
2. In `.env`, uncomment `LAN_IP` and `COMPOSE_PROFILES=lan`. Set `LAN_IP` to the same address.
3. Run `docker compose up -d --build --force-recreate`. If needed, allow inbound TCP 8443 only from your local subnet on the private firewall profile.
4. Visit `https://192.168.1.100:8443` using your chosen address. Verify the certificate SHA-256 fingerprint against `lan/fingerprint.txt` before signing in as `desk` with the password in `lan/password.txt`.

To disable sharing, run `docker compose down` before commenting out the LAN settings. Remove any related firewall rule and restart the local app.

Keep `.env` and `lan/` private. Do not share full Compose configuration output or upload a ZIP of your working directory.

## Offline tests

With the checker running, use PowerShell.

    Get-Content -Raw tests.py | docker compose exec -T checker python -B -

## Licence

IP Desk is available under the [MIT License](LICENSE).
