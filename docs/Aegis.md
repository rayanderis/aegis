# Project Aegis

**Building a Security Operations Center**  
Testing How Three AI Agents Investigate Network Alerts on a Single Desktop

**Rayan Ahmadian**  
December 29th, 2026

---

## *Introduction*

When I sent five pings across my lab network, I knew which machine sent them and why. What I wanted to know was whether I could come to the same conclusion if all I had in front of me were the alerts. Suricata generated five alerts, and when I went through the connection logs in Zeek, I found a possible match for each one. With five of each, it was tempting to pair them up in order. How could I verify that each pair actually described the same event?

I built Aegis, a security operations center (SOC) on a single desktop, to work through questions like this one. I can generate traffic, make changes on a Linux endpoint and compare what I did with what my monitoring tools recorded. I then use the same type of evidence to test how three artificial intelligence (AI) agents investigate an alert and explain their decisions.

## *System Configuration*

I run Proxmox VE on a Framework Desktop with an AMD Ryzen AI Max+ 395 processor, 128 GB of unified memory and a 4 TB solid-state drive. I separated the test endpoint, monitoring services and local models into virtual environments. They still share the same physical memory, which is why I use the Aegis Operations Center to check memory usage and see which services are running when I switch between tests.

I configured my switch to send a copy of selected lab traffic to Security Onion. Within Security Onion, Suricata alerts me when traffic matches a detection rule, while Zeek records information about the connections and Domain Name System (DNS) queries it sees (Security Onion, n.d.-a, n.d.-b).

## *Verifying Network and Endpoint Activity*

During one capture, Security Onion reported 97,488 packets with zero kernel drops. The switch could still have missed traffic, since a packet that never reached the sensor wouldn’t appear in its drop count.

On the Linux endpoint, I used Wazuh’s file integrity monitoring feature to compare a file’s attributes and checksums with the values Wazuh had previously recorded (Wazuh, n.d.). I created two files and edited one of them. Wazuh picked up all three changes, including the increase in size from 14 to 29 bytes. I also checked the SHA-256 hashes in the alerts against the files themselves and verified that they matched. If I saw a connection right after the edit, I’d still want to know which process wrote the file and which one opened the connection.

## *Agent Roles and Alert Review*

I use Hermes to pass an investigation from one agent to the next. Sentinel examines the records and proposes an explanation. Guardian independently reviews the risk and identifies any evidence that is missing. The Commander weighs both assessments and records the final recommendation. I use a local Commander for offline research, while Sol served as Commander when I replayed the ping case with synthetic data.

In that replay, Sentinel recommended `OBSERVE`, which meant to continue monitoring. Guardian recommended `HOLD`, which meant to wait for more evidence. Sol chose `OBSERVE`. That answered the question of what to do next. The timing and traffic pattern still gave me only a weak match for each pair. None of the agents had permission to change the network.

## *Testing the Python Triage Rules*

I also tested whether a Python script could recognize the routine traffic on its own. For the five pings, the rules checked the priority of the alerts, the specific detection rule and its revision, and the number of endpoints involved. In the simulated five-ping case, all five alerts were priority three, involved two endpoints and matched the expected signature revision. With the other checks satisfied, the script returned `OBSERVE`. In six scheduled checks of routine activity, the scheduler created no investigation tasks and made no network changes.

I then took the same five simulated alerts and marked the DNS records as unavailable. The decision changed to `HOLD`. Even though I was testing pings, I had required the script to check whether all of the data sources were available. There’s a difference between checking a log and finding no relevant activity and being unable to check the log at all.

What concerned me more was whether that same requirement could delay a high-priority alert. I removed the coverage information entirely and included a priority-one alert. The script returned `REVIEW`, sending the case to an analyst despite the missing data. All 13 offline checks passed, including the check that rejected a negative alert count. The appendix contains the output from that run.

## *Response Authorization*

I tested the approval process separately with a simulated DNS block. The system rejected a plain-text approval. Once I supplied the required structured approvals, the simulation passed validation, rolled back the change and recorded the action in the audit log. The system rejected a second attempt to use the same approval. The entire test ran with live execution disabled.

## *Timing a Three-Agent Investigation*

For a separate test, I gave the agents a synthetic case involving an authorized backup. Since I already knew the backup was legitimate, I could check the final decision and time each review while Security Onion, Wazuh and the Linux endpoint were running on the same machine.

On my first attempt, Guardian returned an empty response and the request to the local Commander failed with an HTTP 503 error. I added a check for empty decisions, increased the response allowance and kept an unrelated model out of memory. Since I made several changes between attempts, I can’t say which one resolved the issue.

On the completed run, Sentinel used Qwen4 and took 2.05 seconds. Guardian used GLM-4.7-Flash and took 44.24 seconds, while the local Commander used Qwen4 and took 33.52 seconds. All three classified the backup as benign. The reviews ran in sequence and took a total of 79.81 seconds, with the monitoring services and endpoint online throughout the run.

## *Conclusion*

Guardian alone took more than half of the total review time and came to the same conclusion as Sentinel. How often will Guardian catch a mistake that justifies the extra time? The backup gave me a way to time the review, but Sentinel had already made the correct call.

I plan to give the same set of labeled cases to a human analyst working alone, an analyst using one AI assistant and the three-agent system. I’ll compare how long each takes to reach a correct decision, how often each misses a threat or escalates routine activity, and which claims I can verify against the original records.

## *Appendix A. Python Triage Test Record*

I used a fixed clock so I could change the age of a sample without waiting for it to expire. The rules allow a sample to be up to 180 seconds old. At 181 seconds, the otherwise routine case went on hold. I also tested a timestamp five seconds ahead of the clock, which produced the same decision.

```text
PASS five simulated pings OBSERVE
PASS quiet OBSERVE
PASS missing DNS HOLD
PASS bounded HOLD
PASS expired HOLD
PASS future HOLD
PASS truncated HOLD
PASS counts HOLD
PASS revision REVIEW
PASS unknown REVIEW
PASS P2 REVIEW
PASS P1 with missing data REVIEW
PASS invalid count rejected
```

Of the 13 checks, two returned `OBSERVE`, six returned `HOLD` and four returned `REVIEW`. The last input was invalid, so the script rejected it before assigning a decision. For every valid input, I also checked that the script requested no action on the network.

From the repository root, run `python3 tests/triage.py` and compare the output with `tests/results.txt`.

## References

Security Onion. (n.d.-a). [*Suricata*](https://docs.securityonion.net/en/2.4/suricata.html).

Security Onion. (n.d.-b). [*Zeek*](https://docs.securityonion.net/en/2.4/zeek.html).

Wazuh. (n.d.). [*File integrity monitoring*](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).
