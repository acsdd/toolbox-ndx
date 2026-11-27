# Candidate additions

Start with **Report Compare**. It builds on the reports NetworkDX already produces and gives both the workbench and the future Desktop report viewer an immediate use for the same format.

| Order | Candidate | First useful version | Acceptance example |
| --- | --- | --- | --- |
| 1 | Report Compare | Open two saved reports of the same kind and show changed verdicts, configuration and measured values with both timestamps. | Reordered JSON keys produce no change. A changed resolver is visible once. Incompatible versions get a readable explanation. |
| 2 | Support Bundle Review | Preview the files and fields in a local support export, select what to redact, then save a shareable copy. | A sample with a username, host and local path shows each redaction before export. The original file stays intact. |
| 3 | Proxy Settings Inspector | Display the current Windows user's proxy mode, bypass rules and the source of each setting. | Direct, manual and auto-configuration fixtures report the effective mode without downloading or executing a configuration script. |
| 4 | Certificate File Viewer | Open a local certificate file and show validity, subject names, issuer and fingerprint. | An expired fixture explains the date failure and a certificate with several names lists them all. |
| 5 | IP Subnet Calculator | Calculate prefix length, mask, address boundaries and address count offline for IPv4 and IPv6. | Include IPv4 /31 and /32, and IPv6 /64 and /128. Changing inputs sends no traffic. |
| 6 | Adapter Change History | Compare local adapter snapshots saved on demand, highlighting DNS, link, gateway and MTU changes. | Renaming an interface does not create a duplicate. A VPN appearing between two snapshots is clearly dated. |

The first two tools can share the version-aware report reader proposed in the [suite integration plan](suite-integration.md). The next three are independent. Adapter Change History can reuse the comparison view once the adapter snapshot format is stable.
