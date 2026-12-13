## Top-25 CVE

This shows the top-25 vulnerabilities that have more than 50.00% chance of being exploited in the next 30 days.

### EPSS Priority Report (Top 25 of 4265 Total CVEs)

| CVE | Vulnerability | Percentage (Probability) | Percentile | CVSS Score |
| :-- | :------------ | :----------------------: | ---------: | :--------: |
| CVE-2026-98432 | *Description: In the Linux kernel, the following vulnerability has been resolved:

ipv4: free inet_opt and ireq_opt after an RCU grace period

tcp_v4_syn_recv_sock() transfers ownership of ireq->ireq_opt to the
child socket (newinet->inet_opt) without copying it.

Another cpu can concurrently process a retransmitted SYN for the same
request socket, and send a SYNACK from tcp_check_req().
tcp_v4_send_synack() and inet_csk_route_req() read ireq->ireq_opt
under rcu_read_lock() only, and ip_build_and_send_pkt() and
ip_options_build() then read opt->optlen twice.

Note that the SYNACK timer itself is not an issue: it holds a
reference on its request socket, and inet_csk_reqsk_queue_drop()
calls timer_delete_sync() before the child can be freed.

Since commit 079096f103fa ("tcp/dccp: install syn_recv requests
into ehash table"), request sockets are processed without holding
the listener lock, so nothing prevents the child socket from being
freed while the SYNACK is still being built. TCP child sockets do
not have SOCK_RCU_FREE, and inet_sock_destruct() frees inet_opt
with a plain kfree(), leading to a use-after-free in
ip_options_build().

A similar issue exists with request socket migration
(net.ipv4.tcp_migrate_req=1, or a BPF_SK_REUSEPORT_SELECT_OR_MIGRATE
program). reqsk_timer_handler() clones the request socket with
inet_reqsk_clone(), so that the old request socket and its clone
share the same ireq_opt, then reqsk_migrate_reset() clears the
pointer in the old one. Another cpu holding a reference on the old
request socket can still be using these options (sending a SYNACK,
or creating a child in tcp_v4_syn_recv_sock()) when the clone is
freed, and tcp_v4_reqsk_destructor() also uses a plain kfree().

Readers already use RCU, and other paths replacing inet_opt
(do_ip_setsockopt(), cipso_v4_sock_setattr()...) already use
kfree_rcu(). Use kfree_rcu() in inet_sock_destruct() and
tcp_v4_reqsk_destructor() as well.

IPv6 is not affected by the first issue, because tcp_v6_syn_recv_sock()
duplicates the options. tcp_v6_reqsk_destructor() has the same
migration issue with ipv6_opt, which is only set by CALIPSO. This
will be addressed in a separate patch.* | 81.64% | 99.67th | 9.8 |
| CVE-2026-97229 | GitLab Community Edition and Enterprise Edition Integer Overflow or Wraparound Vulnerability | 73.41% | 99.50th | 10.0 |
| CVE-2026-93616 | Check Point Multiple Products Path Traversal Vulnerability | 91.61% | 99.83th | 9.8 |
| CVE-2026-9198 | IBM Langflow Code Injection Vulnerability | 68.05% | 99.37th | 9.8 |
| CVE-2026-9082 | Drupal Core SQL Injection Vulnerability | 89.41% | 99.80th | 9.8 |
| CVE-2026-90436 | Apache Axis Unsafe Reflection Vulnerability | 67.95% | 99.37th | 9.8 |
| CVE-2026-88772 | Citrix NetScaler Improper Restriction of Operations within the Bounds of a Memory Buffer Vulnerability | 76.57% | 99.57th | 8.1 |
| CVE-2026-88771 | Citrix NetScaler Improper Input Validation Vulnerability | 81.85% | 99.68th | 9.8 |
| CVE-2026-87902 | WordPress Core Remote File Inclusion Vulnerability | 93.20% | 99.85th | 8.1 |
| CVE-2026-86060 | MikroTik RouterOS Improper Neutralization of Argument Delimiters in a Command Vulnerability | 88.70% | 99.79th | 9.8 |
| CVE-2026-85706 | GitLab Community Edition and Enterprise Edition Path Traversal Vulnerability | 95.49% | 99.88th | 10.0 |
| CVE-2026-85046 | Google Chromium V8 Type Confusion Vulnerability | 55.70% | 99.11th | 8.8 |
| CVE-2026-83549 | n/a | 63.10% | 99.26th | Error |
| CVE-2026-83548 | n/a | 78.75% | 99.62th | Error |
| CVE-2026-82329 | JFrog Artifactory Improper Authentication Vulnerability | 87.53% | 99.78th | 9.8 |
| CVE-2026-82078 | n/a | 63.05% | 99.26th | Error |
| CVE-2026-81578 | PaperCut NG/MF Missing Authentication for Critical Function Vulnerability | 85.28% | 99.74th | 9.8 |
| CVE-2026-8037 | Progress LoadMaster Command Injection Vulnerability | 99.79% | 99.96th | 9.6 |
| CVE-2026-76504 | Cisco Catalyst SD-WAN Manager Hex Encoding Vulnerability | 60.83% | 99.21th | 9.8 |
| CVE-2026-76460 | Cisco Identity Services Engine Incorrect Use of Privileged APIs Vulnerability | 75.98% | 99.56th | 10.0 |
| CVE-2026-75650 | Adobe Commerce and Magento Improper Neutralization of Special Elements Used in a Template Engine Vulnerability | 99.59% | 99.95th | 10.0 |
| CVE-2026-73570 | Zimbra Collaboration Suite (ZCS) OS Command Injection Vulnerability | 76.62% | 99.57th | 8.9 |
| CVE-2026-72898 | Metabase SQL Injection Vulnerability | 98.90% | 99.94th | 10.0 |
| CVE-2026-71362 | Adobe Commerce and Magento Incorrect Authorization Vulnerability  | 90.49% | 99.82th | 9.1 |
| CVE-2026-6875 | *Description: ServiceNow has addressed a remote code execution vulnerability that was identified in the ServiceNow AI platform. This vulnerability could enable an unauthenticated user, in certain circumstances, to execute code within the ServiceNow platform.


ServiceNow addressed this vulnerability by deploying a security update to hosted instances. Relevant security updates have also been provided to ServiceNow self-hosted customers and partners.




Further, the vulnerability is addressed in the listed patches and family releases, which have been made available to hosted and self-hosted customers, as well as partners. We are not currently aware of exploitation against ServiceNow instances.




We recommend customers promptly apply appropriate updates or upgrade to a patched release if they have not already done so.* | 71.65% | 99.46th | 0.0 |

*Last update:* ***2026-12-13*** *(completed in 11.1297s)*
