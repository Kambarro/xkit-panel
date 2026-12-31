# XKIT user guide

## Getting started

### First sign-in and protocol selection <!-- setup -->

After changing the temporary password, start a clean installation only on a new server. For a move, choose restore and upload the whole archive.

If unsure, start with VLESS REALITY. Check the selection, read the warnings and confirm. Checking alone does not grant access.

Open the Admin subscription on your device. It is a personal subscription, not another panel administrator.

![Protocol selection](setup.webp)

### Connecting with INCY or Happ <!-- connect -->

Open the personal subscription page on the phone. Select INCY, install it and confirm the import. Happ is an alternative. If the handoff fails, copy the import link from the page into the app.

Refresh the subscription, select a profile, connect and open a site. Never post QR codes or links in group chats.

### Basic and expert modes <!-- expert -->

Expert mode exposes more settings. Turning it off hides the controls without reverting changes. Note the original value before editing so you can restore it in the same field.

Open Appearance in Settings. Confirm the warning when enabling expert mode and check for additional fields. If the change is not confirmed, reload settings before editing anything else.

### Appearance, theme and language <!-- appearance -->

Open Settings → Appearance. Choose Classic for a simpler background. Your browser remembers the scene, so you can choose a different one on another device.

Theme switches between light and dark colors. After changing language, close and reopen the guide. Appearance does not affect access.

![Appearance, theme and language](appearance-en.webp)

### Dashboard, graphs and events <!-- dashboard -->

Check alerts and Doctor first. Pick a period and tap a point on the chart to see its value. Compare spikes with server events.

Network interface totals include service traffic. Check the individual user card for quota usage.

### Disk space and cleanup <!-- cleanup -->

Open Disk on the dashboard. Check available space rather than just the size of XKIT files: the system reserves some space.

Check which update archives are marked for removal. Review cleanup shows the amount and a list for inspection. Removal requires confirmation. Scheduled backups are separate.

If blocked, check the last update and restore point. Do not remove files manually during an operation.

![Disk space and cleanup](storage-en.webp)

### Automatic cleanup: age, archives and thresholds <!-- storage-policy -->

Open Expert settings on the disk card. The number of archives to keep (2–10) and the minimum age (24–720 hours) limit which update archives qualify. For example, a 48-hour minimum excludes yesterday’s archive.

Checks run every 1–168 hours. Automatic cleanup handles eligible archives only. Save the settings after editing.

Warning and critical levels are percentages of disk usage including reserved space. The warning must be lower. The soft limit in MB is an alert for update history size, not a write limit.

![Automatic cleanup: age, archives and thresholds](storage-en.webp)

### Events and technical logs <!-- logs -->

Find the incident time in Events. For more detail, open Logs in expert mode, choose a component and level, then filter by a keyword.

Disable the five-second refresh to keep a line in view. Redact panel addresses, IPs, names, keys and subscription links before sharing an excerpt. Never publish an entire downloaded log.

## Users and subscriptions

### Name and user creation <!-- user-name -->

Open Users → Create. Enter a short unique name using Latin letters and numbers, such as alex2. No email address is required.

Use a separate account for each family member. If the connection drops after submission, search the list before trying again.

![User list](people.webp)

### Link and QR code <!-- subscription -->

Find the user by name and open their subscription. Share the page privately or let the owner scan the QR code. If there are no profiles, check access, enabled protocols and group settings.

Pause access if a link leaks. Deleting a message cannot revoke a copied link.

### Exit country and automatic selection <!-- country -->

The country sets the exit for traffic routed through nodes. Automatic selection finds a suitable exit. The master handles traffic when no nodes are configured.

Wait for confirmation and reconnect. There is no need to reimport. If a country is unavailable, check node health and fallback rules.

### Devices and connection limit <!-- devices -->

Set the number of devices allowed at once. Zero means unlimited. Allow at least two for a phone and laptop.

Check the device name before unlinking it. Unlinking does not change the subscription URL.

![User card](person.webp)

### IP monitoring versus device limits <!-- ip-monitor -->

In Users, open Advanced in expert mode. The global switch enables warnings for users with an individual IP limit. IP monitoring alone never disconnects users.

A phone switching from Wi-Fi to mobile can appear under two addresses. Several devices at home can share a single public IP. One alert is not proof of subscription sharing.

![IP monitoring versus device limits](ip-en.webp)

### IP counting window <!-- ip-window -->

Enter how long distinct user IPs are counted, from 10 to 86400 seconds. With a 90-second window, recent addresses may briefly count together.

If switching networks causes alerts, compare the event times with the window. This setting is separate from the Telegram notification cooldown.

![IP counting window](ip-en.webp)

### Individual IP limit <!-- personal-ip -->

Enable global monitoring and open the user card. Set the number of distinct addresses above which you want a warning. Zero removes the individual limit.

If the field is missing, check Users → Advanced and reopen the card. The HWID device limit is separate.

![Individual IP limit](ip-en.webp)

### Internal comment <!-- note -->

Add a short note such as “tablet” to identify the record. It is not shown on the subscriber page. Do not store passwords or tokens here.

Edit the comment on the user card, then leave the field. Reopen the card to check it. A note does not change the name, expiry or subscription link.

### Expiry, traffic and renewal <!-- quota -->

Open the user card and set expiry and traffic allowance or leave them unlimited. Wait for the save confirmation beside the field.

Extending access and resetting traffic are distinct actions. Check the reset schedule separately. Changing limits does not reactivate manually disabled access.

![Subscription limits](person.webp)

### Subscription duration and no expiry <!-- duration -->

In the expert creation form, check the selected number of days before confirming. The infinity symbol means no expiry. For an existing user, the field shows days remaining, not days to add.

If the expiry changed unexpectedly, check the group and renewal settings. A subscription and VPS rental are tracked separately.

![Subscription duration and no expiry](renew-en.webp)

### Auto-renewal and traffic reset <!-- renew -->

Choose daily, weekly, monthly or a custom number of days on the user card. Monthly renewal accounts for short months: a date of January 31 moves to the last day of February.

Enable scheduled traffic resets to give the user a fresh quota each period. Otherwise usage carries over. A manual reset is a separate action. After saving, check the user card to see what happens on the date shown: access renewal or a traffic reset.

For example, suppose the next monthly reset is already scheduled for February 1 and access expires on January 10. On January 10 the panel extends access to February 10. Usage carries over until February 1, when the counter resets without changing the expiry date.

If the panel was offline, the next traffic period starts when the counter actually resets. For example, if the February 1 reset took place on February 28, the next monthly reset is on March 28. This does not move the access renewal date.

For a one-time extension, edit the expiry manually and leave automatic renewal off.

An active subscription with a fixed expiry renews for the first time on the first background check at or after expiry. The new period starts from that boundary, not the check time. Prepaid time is never shortened. Enter a day count for Every N days, not for calendar months.

Without a reset, an exhausted quota can still disable access after renewal. Automatic renewal does not re-enable a manually disabled user. Check previously disabled subscriptions separately.

Unlimited access stays unlimited. With a previous renewal date and traffic reset enabled, the card shows the next reset date. Not scheduled means there is no automatic action scheduled at present.

![Auto-renewal and traffic reset](renew-en.webp)

### Background check interval <!-- enforce -->

Settings → Server → Advanced controls traffic accounting, quota, expiry and IP checks, renewals and reminders. The range is 10–3600 seconds.

Shorter intervals reduce delays but add load. This is not the VPN probe interval. Look in the load balancer for tunnel checks.

![Background check interval](interval-en.webp)

### Groups and personal protocol selection <!-- groups -->

Create a group to share settings and assign it on each user card. A personal protocol selection overrides the group. With neither set, all available subscription protocols apply.

Refresh the subscription in the app and check the profile list.

## Servers and nodes

### Server address and SSH port <!-- node-host -->

In Nodes, add a server. Enter the IP or host name without https:// or a path. Append a custom SSH port after a colon, for example node.example:2222. The default is 22.

Verify the host with the provider. SSH is the management connection, not the VPN port.

![Node host and SSH port](host-en.webp)

### Connection type and transport comparison <!-- transport -->

This is the link between the master and the node, not a phone profile. Open the node card and compare available transports. A comparison alone does not switch the link.

Select a transport, confirm, wait for the outcome and check the tunnel. A node agent is required for inter-server AmneziaWG.

### Node path: Auto, Optimal, IPv4 or IPv6 <!-- path-mode -->

This selects the path from master to node. It does not change the subscription country or phone protocol. Keep Original route if your working connection needs no changes.

Auto provides failover. Optimal considers stability and latency, using speed only from a recent manual comparison. A fixed mode restricts selection to one address family.

Both servers must support IPv6. If an option is unavailable, check path discovery. Compare Mode (the preference) and Active (the current path) after a change.

![Node path: Auto, Optimal, IPv4 or IPv6](path-en.webp)

### Node MTU and the Estimate button <!-- node-mtu -->

Open Nodes → server card → Connection. Expand Advanced for the active transport if necessary. Note the original value.

Estimate suggests an MTU without applying it. Changing transport invalidates the estimate. Saving requires a confirmed original path.

Choose 1000–1420 or 0 to inherit the global value. Apply, wait for confirmation and reopen the card. Do not treat a failed check as a successful change.

### Server rental term <!-- rent -->

This is a payment reminder for the master or a node. Enter 30 for 30 days from now. Enter +30 to extend the remaining term, starting now if already expired.

Calendar dates include the entire day in UTC. No expiry removes the reminder. This does not pay or change your hosting plan.

![Adding 30 days to a rental](rent-en.webp)

### Consumption multiplier <!-- multiplier -->

The multiplier controls how much of a user’s quota is charged for traffic through this node. At ×2, one gigabyte consumes two gigabytes of quota; at ×0.5 it consumes half.

This is not a speed limit and does not reduce traffic billed by the provider.

### Node traffic budget <!-- node-budget -->

On the node card open Rental and traffic → Server traffic limit. Enter the provider allowance in GB. Zero means unlimited. This counter is separate from user quotas.

Match the reset date to the billing period. Then check warning and assignment thresholds. Compare usage with the provider portal as accounting methods may differ.

![Node traffic budget](budget-en.webp)

### Per-node warning threshold <!-- billing-warning -->

Choose when the administrator should review the remaining traffic. For example, an 80% warning allows time before assignments stop at 95%.

Select Use default to inherit the Telegram setting again and check the caption. This does not change the allowance or reset day.

![Per-node warning threshold](budget-en.webp)

### When new assignments stop <!-- billing-stop -->

Choose the percentage of the node allowance at which new assignments should stop. Set it above the warning if you want advance notice.

This is not a hard cap on provider traffic. Check that another exit is available before editing. Save and reopen the card to confirm.

![When new assignments stop](budget-en.webp)

### Node traffic reset day <!-- billing-reset -->

Choose a monthly reset day from 1 to 28 to match the billing cycle. Check the balance manually if your provider uses a different cycle.

Reset traffic clears panel usage after confirmation. It does not change the provider counter or renew subscriptions.

![Node traffic reset day](budget-en.webp)

### Node details, agent and quality <!-- node-check -->

Open the node card. Compare the host, agent state and tunnel check. A reachable agent or SSH service does not prove that traffic passes through the server.

Stale data · VPN: Unknown means the panel could not obtain a fresh status. It does not confirm a node outage. Previous rows remain for reference. The list and the quality ranking refresh independently.

After reconnecting, press Refresh. The warning clears on a successful response. If VPN is then shown as unavailable, run Doctor and test from a device. Do not reboot a server based on stale readings alone.

![Stale node data warning](stale-en.webp)

### Maintenance, agent and VPS report <!-- maintenance -->

In expert mode open Server maintenance on the intended node. Versions lists server components. Agent refers to the node management service, not a phone app.

Check the date of the stored VPS report. A new benchmark consumes resources. An IP region report does not verify end-to-end connectivity.

Before rebooting, check the fallback exit and provider console access. Verify the tunnel afterwards. If SSH or site migration is unconfirmed, check events before trying again.

### Moving clients off a node <!-- move-clients -->

Before maintenance check other nodes for availability and spare capacity. Select Move clients under Load balancing for the intended node. This changes assignments rather than previewing a list.

Check the assignment map and a user connection. Active sessions may need to reconnect. Changing priority alone is not a manual transfer.

![Moving clients off a node](balance-en.webp)

## Load balancing

### How a node is selected <!-- assignments -->

The map shows saved assignments, not active connections. User restrictions and exit availability come first. With several suitable nodes, selection depends on load and the quality policy.

A fallback may be in another country. Reconnect and verify the actual exit.

### Node priority <!-- priority -->

Open Load balancing on a node card. Lower numbers mean higher priority. All else equal, priority 1 wins over priority 2.

This is not a guarantee: high load takes precedence and quality scores matter when enabled. Leave priority alone if you only want to inspect statistics.

![Node priority](balance-en.webp)

### Node cost weight <!-- cost -->

When priority is tied and load and quality have not already decided, the lower cost weight wins.

Use a higher weight for a more expensive server. It is not a hosting charge or quota multiplier. The consumption multiplier under server traffic limit controls quota accounting.

![Node cost weight](balance-en.webp)

### Estimated capacity for one node <!-- capacity -->

Enter the number of online clients that represents full estimated load. With capacity 50, 25 online clients represent 50%. Zero inherits the global capacity.

Capacity compares load. It is not a hard client limit or a speed cap. Compare graphs and quality history before editing.

![Estimated capacity for one node](balance-en.webp)

### Recommended load balancer values <!-- recommend -->

Apply recommended values replaces ten load balancer fields, including drafts. It does not reset the whole panel. Record manual values before confirming.

For a single field, edit just that field instead. Check status after applying. If disconnected, reload the current values before writing again.

### Load threshold <!-- bal-load -->

Enter a fraction of estimated capacity. For example, 0.9 means 90%, or 90 online clients for a capacity of 100. Above this level, new assignments favor a less busy eligible node.

The threshold is not a connection cap and does not disconnect active users. Lowering it cannot add capacity if there is no alternative.

![90% load threshold and 100 clients](load-en.webp)

### Default estimated capacity <!-- bal-defcap -->

Number of online clients corresponding to 100% estimated load. If quality drops at 40 clients, check bandwidth and CPU before adjusting the estimate. This is not a hard connection limit.

Nodes with an individual capacity of zero inherit this value. If only one server changed, set its capacity on its card instead of changing the estimate for all nodes.

![Estimated capacity](load-en.webp)

### Route recheck interval <!-- bal-reeval -->

Time in seconds between reassessments of offline clients. A shorter interval reacts sooner but adds work on the master. It is separate from the VPN health probe interval.

Choose 5–600 seconds. Wait for another cycle and check the assignment map. An active session need not change nodes on each review.

### Prefer quality <!-- bal-quality -->

Enable to account for VPN availability, latency and load rather than priority alone. Check quality history and confirmations before drawing conclusions from one sample.

Compare available nodes for one country and check the last probe times. Adjusting selection preferences cannot restore an unavailable node. Check its tunnel first.

### Minimum score gap <!-- bal-gap -->

How many points a competing node must gain over the current one for a quality switch. Increase it to ignore minor fluctuations. Too large a gap can keep a slower route longer.

With a required gap of 10 points, a 3-point lead is insufficient. If a planned switch has not occurred, also check confirmations and active connections.

### Score confirmations <!-- bal-confirm -->

How many fresh observations must confirm the advantage. Reading the same sample again does not count. Higher values filter out brief spikes but delay a planned switch.

Choose 1–10. A value of 3 requires separate observations. Do not confuse this with the number of failed probes needed to mark a node unavailable.

### VPN uptime window <!-- bal-window -->

Number of hours used to score VPN availability. A short window reacts to failures and recovery faster. Changing it does not erase existing history.

Choose 1–24 hours. If a recovered node still has a low score, check whether earlier failures are inside this period. It is not a recovery delay.

### VPN probe interval <!-- bal-probe -->

Seconds between scheduled path checks. Frequent probes increase load. To assess failure detection, also consider the timeout and consecutive failure count.

The range is 5–300 seconds. Check recent probe times rather than page refreshes: redrawing the list is not a new network test.

### Probe timeout <!-- bal-ptimeout -->

Time allowed for a check in seconds. On slow networks a short wait can look like a failure. Compare against normal response times before adjusting it.

Use 1–30 seconds. A larger value gives slow probes more time but does not make the link faster. Avoid changing the interval and timeout together.

### Consecutive failures <!-- bal-fails -->

After this many consecutive failed probes, the path is considered unavailable. Assignments may move to an eligible fallback.

A skipped probe due to busy rules is not a network failure. Check the reason and the last measurement time.

## Protocols and site

### Choosing a device profile <!-- protocols -->

Start with the profile recommended by the wizard. If the app does not support it, select a compatible subscription profile. Hysteria2 requires UDP. For WS and XHTTP, check path and app support.

Hysteria2 uses UDP with Salamander. If you also want a regular website on the same port number, enable expert mode, open Protocols and expand “Additional HTTPS site on the Hysteria2 port” on the active Hysteria2 card. Check the port number, select Enable site and confirm. This opens a TCP port to all addresses for a separate static site without the panel. Access may pause briefly when nginx reloads. UDP does not change.

The site uses IPv4. It requires an unambiguous server address, a valid domain certificate, a standard nginx configuration and active UFW. XKIT does not add an IPv6 allowance for this IPv4 site. If the legacy panel entry point already uses the port, XKIT will not create a second site there.

To turn it off, select Disable site and confirm. XKIT removes only the configuration and rule it created for this site. Disabling or deleting the protocol or changing its port turns the site off automatically. If XKIT cannot verify ownership, it stops the operation. A new port requires separate confirmation. If the result is unconfirmed, reopen the card and check events before trying again.

Refresh the subscription and test after making changes. Keep your only working profile until the replacement works.

### REALITY target and fallback site <!-- reality-target -->

An empty target or 127.0.0.1:8443 refers to your own local site. REALITY does not require public access to TCP 8443. Check HTTPS and make sure the certificate matches the site name before changing the target.

Avoid changing a working target to troubleshoot an unrelated issue. Check the site and SNI first.

### Server name (SNI) <!-- sni -->

The host name sent during a secure handshake. Usually this is the server domain without a scheme, port or path. After a domain change, check the certificate, target and refreshed subscription.

For REALITY check the names accepted by the selected target; for ordinary TLS check the certificate. This name may differ from the actual connection address.

### Browser fingerprint (uTLS) <!-- utls -->

The TLS client setting included in subscription links. It does not install a browser on the server. If unsupported by the app, revert the setting, refresh and reconnect.

Test a single profile in the same app and network. Keep the server name and transport unchanged so you can identify what affected the connection.

### WS or XHTTP path and gRPC service <!-- path -->

For WS and XHTTP the path must match the server. For gRPC enter the service name. Leave this field empty unless you need to change it. Refresh the device profile after manual edits.

Note the previous path before editing. Never paste the complete subscription URL here. If only one profile stops working, compare its path with the receiving side.

### AmneziaWG and devices <!-- awg -->

Create a separate AmneziaWG peer for each device. Check whether it uses a direct master exit or managed routing. A device profile is not the master-to-node tunnel. Keep its configuration private.

If the configuration is exposed, revoke that device’s access and issue a new one. Test the exit from the device after importing, not just the server status.

### Setting up your site <!-- site -->

Generate a site or upload your own files in the site section. Save the previous version first. After applying, open the domain in a browser and check the home page, styles and images.

If the old site remains visible, check the operation result and site address before uploading again.

### Uploading a static site ZIP <!-- site-zip -->

Keep a copy of the previous site. Place index.html at the ZIP root, not inside a project folder. Use a static archive up to 10 MB with pages, styles, images and fonts. Server-side scripts are not executed.

After uploading, verify the home page and its resources. Node synchronization is a separate action. Before using it, make sure the nodes do not need to retain another version.

## Routing and DNS

### Checking a site route <!-- routing -->

Look up the domain in routing settings and check which rule determined the exit. Auto depends on whether nodes are configured. Antifilter routes list matches and applicable overrides through nodes.

The panel cannot see all phone exclusions. Check the result on the device.

### Routing modes <!-- routing-modes -->

Open routing settings under Network in expert mode. Selecting a mode changes it; it does not open a preview. Note the current selection first.

Solo uses the master alone. Without nodes, Auto works like Solo. With nodes, it routes traffic to Russian destinations directly through the master. In RU-direct, other destinations use nodes. Antifilter selects destinations by lists. Custom overrides also matter.

Check a familiar site in the route map and refresh the subscription. Restore the original mode if necessary. All configured nodes failing is not the same as having no nodes.

### List updates and /24 expansion <!-- route-lists -->

In Antifilter mode check list status. If outdated, request an update and wait for the outcome. Diagnose download failures before editing your own rules.

Extending to /24 can include neighboring addresses used by other sites. If an unrelated site changes route, compare with expansion off. Review custom rules for specific exceptions.

![List updates and /24 expansion](rules-en.webp)

### Custom rules: site, IP, network and categories <!-- custom-rules -->

Enter one address per line under Site rules. A pasted URL contributes its host. A rule for example.com also covers subdomains. Do not enter a whole network when you mean one IP.

Pick an action and add it to the list. Review conflicts before saving: block comes first, then direct, then via a node. Rules apply across users.

Save and verify on the map. Unsaved drafts are not tested. Refresh in INCY. For Happ open the subscription page and apply the changes to Happ.

![Custom rules: site, IP, network and categories](rules-en.webp)

### BitTorrent blocking <!-- torrent -->

Find the recognized BitTorrent option in the custom rule lists. It applies to all clients when saved.

The master can inspect only traffic that passes through it. Unrecognized connections and direct device traffic are not covered. This is not a device-wide block.

### Android app exclusions <!-- android-apps -->

Enter exact package names such as com.example.App, one per line. Preserve case. Do not enter domains, URLs or wildcards.

Apply and refresh the subscription. App support varies. Verify traffic from the specific app.

### Happ ProviderID for Android exclusions <!-- provider -->

INCY does not need ProviderID. In Happ this field is for subscription-managed app exclusions. Use only an assigned identifier. Never enter a Telegram ID, URL or API key.

After saving, refresh through the subscription page and check exclusions. If you do not need them, leave this option alone.

### Server DNS <!-- server-dns -->

Open Settings → Server DNS → Check DNS. The master looks up a test name through the system and separately on the resolvers in resolv.conf. This does not change settings, routes or node health.

The system may use cached or local records. Direct checks request IPv4 (A) and IPv6 (AAAA) records over UDP and TCP. An empty AAAA response is not a DNS outage. If UDP times out but TCP works, connections by name may be delayed. This does not prove a node outage.

Master Xray checks the resolvers in the file directly. It does not identify which resolver the running core used. In Node DNS, select a node. The node runs its own checks over the management channel. The AWG check runs inside the active tunnel. If the node is unreachable, the result is unknown. Use Subscription DNS separately for client profiles.

In Master OS DNS, On disk shows the order in resolv.conf, not the last server to reply. The direct system resolver considers the first three addresses. The fourth and later entries are not backups even when they answer direct queries. If the limit is unknown or a local stub is in use, do not infer actual order from the file. Both checks query up to 16 addresses directly. Longer lists are shown in full but cannot be edited.

Choose Check system and backup. When failover testing is available, only the test lookup simulates a primary timeout. Compare the failover time with the entire node check timeout. Even a working backup may answer too late. A responding address identifies the server for that lookup only.

If a service manages the file, change DNS through that service. If the list is incomplete or ownership uncertain, check network settings first. Managing a network interface does not necessarily mean managing the file. An independent static file may allow reordering only. The panel does not copy interface DNS into the file.

In either mode, use Move up and Move down or press Alt + ↑ / ↓ in an address field. For example, move a working server from fourth to second. Reordering the same addresses preserves other lines and options. The first two servers must respond over both UDP and TCP. If the second fails, move a working server into its place. Reordering can retain other failed entries with a warning. The panel checks enabled nodes with hostnames before switching. After the switch and again before saving, their names must resolve and their current routes must work.

If replacement is available, enter 2–16 distinct public IPs without ports or URLs. Use Add address and Remove. Replacement requires all proposed addresses to pass and sets options timeout:1 attempts:2. Only master OS DNS changes, not node, Xray, AWG or subscription settings.

Choose Check and compare. Review both lists, warnings and replies. The preview expires in 120 s. A trial starts only after confirmation. Access by name may fail. Check the panel and node connectivity. Before the countdown ends, choose Confirm DNS in the same tab or Roll back now. Failed checks or no confirmation within 90 s of switching trigger a rollback attempt. If a response is lost, refresh status instead of repeating the command. To undo a saved change, choose an available previous or pre-XKIT copy and check it again.

After a reboot, refresh status. The order can change: the panel compares the file with the saved result but does not automatically reapply it. If the file changed outside the panel, find out why before editing DNS.

The common list is a template, not a bulk command. Check and confirm each node separately. A custom list replaces the template for the selected exit. Xray supports IP, tcp://IP and https://IP/dns-query. Changing Xray DNS restarts that core and may interrupt connections. AWG only accepts IPv4 addresses without schemes or ports. Tunnel DNS does not replace the node’s Xray settings. If the result is unknown, reconcile it before attempting another change.

If the change was interrupted, select the same server and choose Reconcile Xray. Once confirmed, reconciliation may restore a verified backup and restart Xray. If you restored the database and the DNS list on the node differs from the panel record, compare both lists. Do not approve the replacement if you do not know who changed the file.

Connectivity unconfirmed does not mean the node is disabled. If the endpoint name cannot be resolved, check the master DNS. For a domain on a supported managed Xray path, open Node → Connection → Show addresses. Refresh addresses checks candidates without switching the active path. Confirmations expire with DNS records and do not survive a restart. The original route does not use this cache.

### Subscription DNS <!-- dns -->

DNS resolves site names into IP addresses. Subscription settings separate direct and tunneled queries. Use an IP address, DoH with https:// or DoT with tls://.

If an IP works but a name does not, check the DNS entries and refresh the profile in the app.

### Direct DNS <!-- dns-direct -->

In Subscription DNS, check the direct resolver field. It applies to the subscription profile, not the operating system of the server. Keep a copy of the old address and change one field at a time.

Enter an IP or a supported secure DNS address. Save, refresh the subscription and check name resolution on the device. Restore the previous address if needed.

![Direct DNS](resolvers-en.webp)

### Tunneled DNS <!-- dns-remote -->

Enter resolvers for tunneled queries one per line or separated by commas. Defaults are Cloudflare and Google.

Keep a copy of the old list. If names stop resolving, restore it and refresh the subscription.

### Ad blocking <!-- ads -->

Change the setting on the subscription page if available. Wait for confirmation and refresh. If a site breaks, compare with the previous filtering level. Domain rules cannot remove all embedded ads.

After reconnecting, test the same site on the same device. If reverting the level solves the problem, keep it and check which domains the site requires.

### BBR and network buffers <!-- bbr -->

Open Settings → Network → Connection tuning. The switch changes system-wide TCP congestion control, fq queuing, IPv4 forwarding and buffer limits up to 16 MB. It cannot raise your provider’s speed cap.

Leave a stable connection alone. After a change, check the panel message and compare speeds on the same path. Do not retry blindly if the kernel lacks BBR support.

### MTU: device to master <!-- mtu-client -->

MTU limits packet size. If small requests work but large pages stall only on mobile, first try one user’s override. DNS and connection quality may also explain the symptom.

Note both original values under Network. For the first leg edit only Client → master within 1000–1420. Without measurements start with the standard 1280. Save, refresh the profile and repeat the test.

Very small packets add overhead. Restore the original value if there is no improvement. Personal overrides take precedence.

![MTU: device to master](mtu-en.webp)

### MTU: master to node <!-- mtu-node -->

The second value is the default for the link between servers. If just one node is affected, check its override and transport. Lowering the phone MTU cannot replace testing this leg.

Record the current values, change only the second field and save. Compare tunnel status and the same page through the same node. On error, reload settings and check whether the node applied the change before editing anything else.

If rejected, check nodes inheriting the default for pending jobs, unconfirmed site migrations or a path mode other than Original. Check fallback availability before switching a working node.

![MTU: master to node](mtu-en.webp)

### Per-user MTU <!-- personal-mtu -->

In expert mode open the user card and find MTU client → master. Select Recommended value or enter an integer from 1000 to 1420. The value is only a draft until you press Save.

This is a calculation, not a measurement on the phone. The panel subtracts 80 from the default, with a floor of 1000. For example, 1280 yields 1200. Checking the master-to-node path is a separate operation.

After saving, refresh the subscription or reimport the configuration. Test on the same device and network. Clear the field and save to inherit the default again.

![Per-user MTU](personal-en.webp)

## Telegram and integrations

### Telegram bot token <!-- bot-token -->

Create a bot in a private chat with the official @BotFather using /newbot. Paste the token in Telegram settings and check the owner ID before saving.

The token controls the bot. If exposed, revoke it in BotFather and enter a new one in XKIT.

### Owner Telegram ID <!-- owner-id -->

Enter your numeric account ID, not your @name or phone number. Verify every digit: this account receives administrative access.

Check the menu in a private chat. Invite subscribers instead of changing the owner.

### Invitations and bot roles <!-- bot-menu -->

The owner can grant access, send subscriptions and check server state. Select a user, generate an invitation and share it privately. Subscribers only manage their own subscription.

Use /menu if buttons expire. The bot runs inside the panel and cannot replace SSH recovery.

### Repeated Telegram warnings <!-- cooldown -->

Open Telegram notifications in Integrations. Choose 1–1440 minutes. For example, 60 minutes limits repeated warnings for the same issue, not every message from the bot.

This affects IP, user quota and node traffic warnings. It does not change check frequency or reconnect the bot. If even the first message is missing, verify the recipient link.

![Repeated Telegram warnings](alerts-en.webp)

### Node usage warning for the administrator <!-- node-alert -->

Enter the percentage of the node allowance used. At 80% of 500 GB, the warning threshold is 400 GB. Check the node has an allowance and no individual warning override.

This notifies the administrator. It does not stop new assignments. The node traffic limit has a separate control for that.

![Node usage warning for the administrator](alerts-en.webp)

### User quota warning <!-- user-alert -->

The threshold is the used share of the personal quota. At 90% of 10 GB, 9 GB have been used, not 9 GB remaining.

Check the user has a quota and a linked Telegram account. A warning does not add traffic or renew access. Use the administrator alert for server traffic.

![User quota warning](alerts-en.webp)

### Webhook URL <!-- webhook-url -->

In expert mode open Settings → Integrations → Webhook. Use a trusted HTTPS address without a username or password. HTTP is allowed only for a literal loopback IP. Redirects are not followed. Never paste a subscription link: events can contain client data.

Press Save. The saved address is hidden. Leave the input blank to keep it or enter a new address to replace it. To stop delivery select Disable and remove address, then save. Unconfirmed edits remain in the form. If disconnected, check settings before retrying.

Test sends one request to the saved address regardless of the event filter. Save your changes first. Success means the receiver returned HTTP 2xx, not that it completed downstream processing. On failure check the address, certificate and receiver logs.

### HMAC signing secret <!-- webhook-sign -->

Set a shared secret on the panel and receiver. Configure the receiver to verify signatures before processing events. Rotate the secret on both sides together. Never reuse your administrator password.

The saved secret is hidden. A blank input keeps it unchanged. To remove it select Remove signing secret and save. Requests without a secret are unsigned.

The signature travels in X-XKIT-Signature. If verification fails, check both configurations and the original request body.

### Webhook events <!-- webhook-events -->

Expand a group and select events. For example, choose Created under Clients and Node down under Availability and balancing. The corresponding codes are client_created and node_down. You do not need to type them.

Select All events, including future ones explicitly to subscribe to everything. An empty selection does not enable all events. A separate checkbox preserves previous codes not listed here. Generic names such as client do not replace exact codes. Select the events you want and uncheck legacy codes you no longer need.

Press Save. Test verifies that the receiver responds, not that your filter matches. To verify filtering, check the receiver when a selected event occurs.

![Selecting webhook events](events-en.webp)

### API keys <!-- api-key -->

Choose read-only access for monitoring. Grant full access only to integrations that must modify data. Store the key securely. Revoke a leaked key and configure a replacement.

In Integrations create a separately named key for each service. During rotation test the new key before revoking the old one. If you suspect a leak, revoke the old key immediately.

## Updates and recovery

### Creating a backup <!-- backup -->

Open Settings → Backups. Create and verify a backup, then download the entire file to another device. Store it securely: it contains access keys.

Check the schedule, retention and latest successful backup. Verify the recipient before sending to Telegram.

![Backups](copies.webp)

### Backup interval and retention <!-- backup-schedule -->

Enable scheduled backups and expand Advanced. The interval is in hours and retention is in days. Initial values are every 24 hours, retain for 14 days and keep at least 3 copies.

The minimum protects recent copies from expiry. Save and check the last verified backup time. A file on the same disk will not protect you if the VPS is lost.

![Backup interval and retention](schedule-en.webp)

### Telegram backup recipient <!-- backup-delivery -->

Check the recipient in Backups before enabling delivery. Archives contain access data. Use password protection and keep the password outside the chat.

If delivery is paused after a restore or recipient change, verify the bot owner again. Only then enable sending and save. Confirm a new backup arrived in the intended chat. A local file alone does not prove delivery.

![Telegram backup recipient](schedule-en.webp)

### Password protection for backups <!-- encrypt -->

In expert mode enable encryption in Backups, enter the password twice and save. Create and verify a new backup.

Only future archives are affected. Older protected files still need their original passwords even after protection is disabled. Store passwords separately: lost passwords cannot be recovered.

### Restoring or moving to a new VPS <!-- restore -->

Back up the current installation. Choose restore at first sign-in on a new VPS or restore from file in Backups on an existing panel.

Upload the full archive and review the date, domain, users and warnings. Restore replaces rather than merges data. Expect a brief interruption.

Use the destination panel credentials. Verify DNS, certificate, nodes and a subscription from a phone. A domain change may require new links.

![Restore from file](copies.webp)

### Updating the panel: MAIN and DEV <!-- update -->

On a separate fresh test VPS, use the DEV command from the release README. The installer and the tag after `--dev` must match. MAIN starts first to provide a safe return point, then DEV starts. Wait for confirmation of the selected version. On an existing server, use panel updates instead of the installer.

First download a verified backup. Select MAIN in panel updates for stable releases. Use DEV only for testing after reading the notes.

After several consecutive DEV releases, the quick check on older panels may miss the stable version. Open the version list in expert mode and select the release you need on the MAIN tab. If it is missing, do not install DEV in its place.

Confirm installation once. After restart check the version, sign-in, subscription and events. Xray and agents are updated separately.

### Panel, Xray and agent versions <!-- versions -->

Compare the installed and offered versions of the intended component. For UI changes, updating the panel alone is normally sufficient. Avoid upgrading the core and all nodes together: that makes failures harder to isolate.

Experts can select an Xray version. Prefer the recommended one because differences in rule handling can disrupt routing. Check Doctor, login and a subscription after changing it. Find the agent version in the individual node’s maintenance section.

### Update protection and automatic rollback <!-- rollback -->

During installation a separate service checks the new panel version and readiness. If startup fails, it tries to restore the previous program and the data saved just before installation. Protection is automatic.

In expert mode open Settings → Backups and updates → Update protection. Check result reads the outcome of the last operation. It does not start a rollback or installation.

If the panel is unavailable, do not start a second installation. Check status over SSH. When returning after a successful update, avoid replacing current data with an older snapshot.

![Update protection and automatic rollback](rollback-en.webp)

### How long does the startup check take? <!-- rollback-time -->

After starting the new panel, the installer waits up to 90 seconds for it to become ready. The check can finish sooner if the panel responds with the expected version.

This limit applies to startup only. Downloading, verifying the signature, preparing backups and any rollback take additional time. Wait for the result and check the installed version.

![How long does the startup check take?](rollback-en.webp)

### Panel unavailable after an update <!-- recovery -->

Let automatic rollback finish. Do not start another update while it runs. If access does not return, use SSH to reach the server.

Independent Recovery restores the program. Restoring a database snapshot is separate and can discard recent records. Preserve the current database first. Keep SSH instructions off the server.

## Troubleshooting

### Doctor and server diagnostics <!-- doctor -->

On the dashboard, select Check and expand Doctor. The master repairs below require expert mode. First verify your backup and access to the provider console. Select an action and read the warning. Cancel closes the dialog without changes. Confirm starts the operation in the background.

Hysteria2 site. Doctor checks only additional sites explicitly enabled for active protocols. If a UFW rule is missing, Doctor offers to open that specific site port, for example “Open TCP 8443”. This allows public access from all addresses. An nginx reload may briefly interrupt access. UDP does not change. Check the result for the same port and open the site from another network. There is no action if the state is unknown. An old XKIT rule for TCP 8443 is informational only. Review it under Firewall.

Master SSH. Doctor checks the primary login and fallback port 22 separately. If port 22 is public and an old XKIT rule limits the primary port to one IP, select “Set up secure SSH access”. Check the IP shown: it comes from the rule, not your browser. Select Cancel if you cannot connect from that IP. After confirmation the primary port will be public and only that IP will be able to reach port 22.

Keep your current SSH session open. Wait for Doctor to show the login command. You cannot confirm from a session opened before the port was ready. Open a new terminal and run `ssh -o ControlMaster=no -S none -p PORT root@HOST` from the specified IP. Replace PORT with the primary port shown in Doctor and HOST with your master address. In the second SSH session, run `xkit-panel ssh-confirm` as root. This command is for the installed panel. Without confirmation within 5 minutes, rollback starts. If you closed Doctor, expand it again to see the instructions while confirmation is pending. Do not start the change again. Check both logins before ending your current session.

SSH bans. If the Fail2ban and nftables lists differ, some addresses on the Fail2ban list may still reach SSH. Doctor displays a warning without adding or lifting bans. Run the check again. If the mismatch persists, keep your SSH session open and ask the administrator to check management addresses and the IPv4 and IPv6 rules.

nginx configuration. “Fix template” changes only a recognized outdated XKIT template. The panel backs up the settings, checks the configuration and asks nginx to reload it. Review custom configurations manually.

nginx response and Xray response. If the service is still not responding, Doctor may offer to reload the verified nginx configuration or restart Xray. Reloading nginx may briefly interrupt site and panel access. Restarting Xray drops active connections. Pick a time when users can reconnect.

Wait for the operation result and a fresh Doctor check. If the result is unconfirmed, open Repair history and run the check again before retrying. Then connect from a device: a responsive service alone does not guarantee internet access on the phone.

Certificate validity and TLS renewal are separate checks. An active timer is not enough: standalone Certbot may need port 80 while nginx is using it. Doctor inspects the configuration without contacting the certificate authority. Domain renewal does not apply to IP-only installations.

Select “Set up auto-renewal”. Verify the domain in the confirmation dialog, DNS and external access to TCP port 80. If Doctor offers setup, you do not need SSH access. If the button is missing, read the reason and recommendation in the renewal row. For example, if Certbot has custom settings, first ask your administrator how the certificate is renewed.

Doctor lists the changes in the confirmation dialog. XKIT backs up the settings in `/var/lib/xkit-tls/<id>/`, where `<id>` identifies this operation. When updating the nginx template, Doctor adds ACME domain validation (HTTP-01), explicitly binds the local listener to `127.0.0.1:8081` and separates API errors from panel page errors as needed.

As needed, XKIT prepares a directory for challenge files, switches Certbot to webroot and adds a hook to reload nginx after renewal without restarting it. Doctor checks the standard `certbot.timer` and enables and starts it if needed.

During rollback, XKIT does not stop a running timer because an administrator may have started it. If the timer was inactive before setup but is now running, XKIT keeps the journal and backup, undoes other changes where safe and reports that rollback could not be verified. Check the schedule before retrying. Do not disable the timer without checking it first.

When undoing timer enablement, XKIT moves its own link to the private directory `/etc/systemd/.xkit-tls-retired/`. A link there does not activate the timer. If the link was replaced, XKIT keeps the journal for review.

A test renewal against Let's Encrypt staging does not replace the live certificate or key. The panel waits up to 8 minutes for the result. Wait for Doctor to recheck the same domain. If the result is unconfirmed, open Repair history and repeat the check, not the setup.

If the nginx state is ambiguous, Doctor will not offer to change the template automatically. Check the nginx configuration and response, then run Doctor again. On failure, XKIT tries to undo only its own changes without overwriting other edits. If rollback is unconfirmed, compare the current settings with the backup in `/var/lib/xkit-tls/<id>/`. The file `/etc/letsencrypt/renewal/.xkit-panel-backup` is only a possible remnant of an earlier migration of Certbot settings. Do not restore a backup blindly.

The panel backs up affected settings before changing them. This is not a full server snapshot. On failure, Doctor tries to undo only its own changes to UFW or the nginx template. If the configuration has changed in the meantime, review it manually. Dropped connections are not automatically restored.

As an alternative to the panel, check the settings over SSH as root with `xkit-panel --check-tls-renewal`. For a dedicated certificate on the standard XKIT website with no third-party automation, you can run `xkit-panel --repair-tls-renewal --confirm example.com` with your master domain. Do not run this command while setup is in progress in the panel. Run Doctor again when it finishes.

### Connected but no internet <!-- no-internet -->

Check that access is active and that time and traffic limits are not exhausted. Refresh the subscription and try a different available profile.

If everyone is affected, check Doctor, Xray and nodes. For a single site, check its route and DNS. Compare Wi-Fi and mobile data.

### Password, SSH and server security <!-- security -->

Store the panel address and provider console access separately. Use a unique password. Before changing SSH or firewall settings, make sure you can still reach the server.

Keep the current session open until a second login succeeds. If denied, check address, port, firewall and Fail2ban blocks.

On a fresh DEV installation, check the installer prompt for the actual SSH port. If the installer prepares a new public port, fallback port 22 will only be accessible from the installation IP. Keep the first session open. Wait for the port readiness prompt, then open a new terminal and run `ssh -o ControlMaster=no -S none -p PORT root@HOST` from the same IP. Replace PORT with the new port and HOST with the master address.

In the second SSH session, run `/var/lib/xkit-ssh/xkit-panel ssh-confirm` as root. This is a temporary verified DEV copy: the system command may still run the previous MAIN version during installation. Without confirmation within 5 minutes, rollback starts. If verification fails, keep the working session open and check both logins from the provider console.

Panel updates and IP changes do not automatically change SSH rules. Existing private access rules are not widened. If your IP changes, review the allowed IPs manually. For an older XKIT configuration, open Doctor: it requires separate approval and uses the installed panel command.

### Firewall: ports and UFW rules <!-- firewall -->

TCP 443 is the main HTTPS entry point on the master. On new installations nginx listens on TCP 8443 locally only. REALITY and the TLS dispatcher use the local site at 127.0.0.1:8443 independently of Hysteria2. Hysteria2 defaults to UDP 8443 with Salamander. Enabling the protocol does not open an additional public TCP port.

When enabling an empty UFW for the first time, the installer allows TCP 80 and 443 for web access. If UFW is already active, its web rules stay unchanged. A conflicting third-party UFW profile or ambiguous rules prevent an automatic SSH port change. Do not remove rules to bypass the check.

If SSH uses more than one port other than 22, or the panel cannot identify the SSH ports, general UFW sync leaves the rules unchanged. Review the rules manually and keep both primary and fallback access.

On older installations, check whether you still need alternate access over TCP 8443. In expert mode, open Settings → Server → Firewall. A separate button appears only if the panel recognizes an old XKIT rule and can remove it. First sign in via TCP 443 and check your links: alternate panel access, subscriptions and TGWeb may stop working at the address with port 8443. Removal is unavailable when connected via 8443. If Hysteria2 uses the port or the state is unclear, do not assume the port will close. Check the protocol card and active rules.

Open Settings → Server in expert mode. Compare the expected port and TCP or UDP transport with active rules. An open port does not prove a service is running.

Before synchronization verify the SSH port and provider console access. Keep the current session open until a second login succeeds. If local rules are correct, check provider network restrictions too.

### Fail2ban and failed logins <!-- bans -->

Fail2ban watches failed SSH logins. A running service and ban counters show what Fail2ban decided, not whether the server actually blocked those addresses. Run Doctor on the dashboard and check the master and each node separately.

Without the nft utility, the nftables action cannot block addresses. Having iptables installed is not enough. Before making changes, check provider console access and make sure no management IP is banned. For a node, also check the master address. Do not start nftables.service or load /etc/nftables.conf over UFW.

To restore the dependency, an administrator can run `xkit-panel repair-fail2ban-nft --confirm MANAGEMENT_IP` as root over SSH. Substitute the actual IP and append any other management IPs separated by spaces. On a node, use a verified panel binary for its architecture and include the master IP. This command does not start the panel. Multiple jails or unverified access prevent installation.

Run Doctor again after installing the utility. Previously failed bans may still exist only in Fail2ban. If an action failed, a rule is missing or the lists differ, ask the administrator to compare the SSH port, input chain and blocked IPv4 and IPv6 addresses. Do not flush rules or clear bans.

Waiting for first ban means the rule is created on demand. Do not deliberately trigger a ban. Check again after the first natural ban. If the action targets the wrong SSH port, check both primary and fallback access. Installing nft alone will not correct the port.

If login stops responding after several incorrect passwords, stop retrying. From an existing session check Fail2ban status, the failure time and the relevant service log.

A blocked source IP does not mean the server is down. If everyone is affected, check Doctor and provider console access. Do not disable protection to test a password.

### Restarting services <!-- restart -->

Check Doctor and logs first. Restarting the panel briefly interrupts administration, restarting Xray interrupts active tunnels, and restarting nginx can interrupt web access. Save your changes first.

Choose only the affected service. Avoid restarting everything during an update or restore. Wait for startup and verify the original symptom. If access does not return, check status from the console instead of pressing the button again.