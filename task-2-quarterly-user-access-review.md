# Task 2: Quarterly User Access Review

Review date: 30 November 2026. Company: Ghatpath Coach Lines Pvt Ltd (fictional). I checked the HR roster for people who left, the contractor list for expired access, and whether their accounts were still enabled in the directory, VPN and Booking Console exports.

| Person | System | Problem | What to do |
|---|---|---|---|
| Aarti Deshpande (GCL-0181) | Directory | Left on 14 Nov 2026, but account is still enabled; last logon 21 Nov 2026, after leaving | Disable today, escalate to the security lead as a possible incident, keep logs |
| Aarti Deshpande (GCL-0181) | VPN | Left on 14 Nov 2026, but VPN account is still enabled; VPN sessions on 14 and 21 Nov 2026, after leaving | Disable today, escalate to the security lead as a possible incident, keep logs |
| Madhuri Gavade (GCL-0037) | VPN | Left on 30 Sep 2026, but VPN account is still enabled with admin group; VPN session started 30 Sep 2026 18:10 UTC (1 Oct IST), after leaving | Disable today, escalate to the security lead as a possible incident, keep logs |
| Harshad Shaikh (GCL-0182) | Directory | Left on 16 Oct 2026, but account is still enabled | Disable within 1 working day |
| Harshad Shaikh (GCL-0182) | VPN | Left on 16 Oct 2026, but VPN account is still enabled | Disable within 1 working day |
| Seema Pujari (CTR-04) | Directory | Contractor access ended 31 Oct 2026, but account is still enabled | Disable within 1 working day and tell the sponsor |
| Seema Pujari (CTR-04) | Booking Console | Contractor access ended 31 Oct 2026, but account is still Active | Disable within 1 working day and tell the sponsor |
| Kailas Sawant (CTR-12) | VPN | Contractor access ended 15 Nov 2026, but VPN account is still enabled | Disable within 1 working day and tell the sponsor |

## Finance System check for leavers and expired contractors

Added after reviewer feedback, so every leaver and expired contractor also has a Finance System row showing whether an account exists and whether it is still enabled.

| Person | System | Check result | What to do |
|---|---|---|---|
| Aarti Deshpande (GCL-0181) | Finance | No Finance account found | No action |
| Madhuri Gavade (GCL-0037) | Finance | No Finance account found | No action |
| Harshad Shaikh (GCL-0182) | Finance | Left on 16 Oct 2026, but Finance account GCL0182 is still active (active = Y) with ap_clerk, payment_creator and gl_viewer roles; last login 15 Oct 2026 | Disable within 1 working day; payment_creator access for a leaver is a priority |
| Amit Jadhav (GCL-0204) | Finance | Left on 29 May 2026; Finance account GCL0204 is already disabled (active = N), last login 29 May 2026 | No action; correctly disabled |
| Seema Pujari (CTR-04) | Finance | No Finance account found | No action |
| Kailas Sawant (CTR-12) | Finance | No Finance account found | No action |

## Message to the IT team

Hi team, I completed the quarterly user access review for 30 November 2026. The most urgent item is Aarti Deshpande: she left on 14 November, but her directory and VPN accounts are still enabled and show activity on 21 November, after she left. Please disable her accounts today, escalate this to the security lead as a possible incident, and keep the logs. Madhuri Gavade's admin VPN account is also still enabled after she left on 30 September, with a session after her exit date, so that needs the same urgent treatment. The remaining accounts in the table should be disabled within one working day. Thanks, Anugrah
