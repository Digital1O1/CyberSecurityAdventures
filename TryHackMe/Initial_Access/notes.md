#[Red Team Recon](https://tryhackme.com/room/redteamrecon)

# Taxonomy of Reconnaissance
## Broken into two parts 
1) Passive Recon
    - Can be carried out by watching passively 
2) Active recon
    - Needs interaction with the target to provoke it in order to observe a response 

## Passive recon
- No interaction with target 
- Heavily relies on public available information that's collected/maintained by a third party   - Example : OSINT is used to collect public info about a target 

## Active recon
- Requires interaction wtih the target by sending requests/packets and observing if/how it responds 
- If the reponses were collected or if there was a lack of them would enable us to expand the picture we started making using passive recon
- Examples of active recon
    - Using NMAP to scan target subnets/live hosts 

# Built in Tools
## whois
- Is a request/response protocol that follows the RFC 3912 specification 
- The WHOIS server listens on the TCP port 43 for incoming requests 
- The domain registrar is responsible for maintaining the WHOIS record for the domain names it leases 
- `whois` will query the WHOIS server to grab all saved records and an provide the following - Registrar WHOIS server
 - Registrar URL
 - Record creation date
 - Record update date
 - Registrant contact info and address (unless withheld for privacy)
 - Admin contact info and address (unless withheld for privacy)
 - Tech contact info and address (unless withheld for privacy)

```bash
pentester@TryHackMe$ whois thmredteam.com
[Querying whois.verisign-grs.com]
[Redirected to whois.namecheap.com]
[Querying whois.namecheap.com]
[whois.namecheap.com]
Domain name: thmredteam.com
Registry Domain ID: 2643258257_DOMAIN_COM-VRSN
Registrar WHOIS Server: whois.namecheap.com
Registrar URL: http://www.namecheap.com
Updated Date: 0001-01-01T00:00:00.00Z
Creation Date: 2021-09-24T14:04:16.00Z
Registrar Registration Expiration Date: 2022-09-24T14:04:16.00Z
Registrar: NAMECHEAP INC
Registrar IANA ID: 1068
Registrar Abuse Contact Email: abuse@namecheap.com
Registrar Abuse Contact Phone: +1.6613102107
Reseller: NAMECHEAP INC
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Registry Registrant ID: 
Registrant Name: Withheld for Privacy Purposes
Registrant Organisation: Privacy service provided by Withheld for Privacy ehf
Registrant Street: Kalkofnsvegur 2 
Registrant City: Reykjavik
Registrant State/Province: Capital Region
Registrant Postal Code: 101
Registrant Country: IS
Registrant Phone: +354.4212434
Registrant Phone Ext: 
Registrant Fax: 
Registrant Fax Ext: 
Registrant Email: 4c9d5617f14e4088a4396b2f25430925.protect@withheldforprivacy.com
Registry Admin ID: 
Admin Name: Withheld for Privacy Purposes
[...]
Tech Name: Withheld for Privacy Purposes
[...]
Name Server: kip.ns.cloudflare.comName Server: uma.ns.cloudflare.com
DNSSEC: unsigned
URL of the ICANN WHOIS Data Problem Reporting System: http://wdprs.internic.net/
>>> Last update of WHOIS database: 2021-10-13T10:42:40.11Z <<<
For more information on Whois status codes, please visit https://icann.org/epp
```

## With the output above
- We can get A LOT of information with just a `domain name`
- And possibly a :
    - Name
    - Email address
    - Postal address
    - Phone number 
- At the end of the whois query, we can get the authoritative name servers for the domain in question

# The importance of DNS servers 
- Translate human-readable domain names into numerical IP addresses 
- Enables users to access websites w/o memorizing complex numbers 

# DNS queries 
- Can be executed with different tools found on our system
- Most common tool : `nslookup`
    - In the following query we can see how `nslookup` uses the default DNS server to get the A and AAAA records related to our domain 
    ```bash
        pentester@TryHackMe$ nslookup cafe.thmredteam.com
        Server:		127.0.0.53
        Address:	127.0.0.53#53
        Non-authoritative answer:
        Name:	cafe.thmredteam.com
        Address: 104.21.93.169
        Name:	cafe.thmredteam.com
        Address: 172.67.212.249
        Name:	cafe.thmredteam.com
        Address: 2606:4700:3034::ac43:d4f9
        Name:	cafe.thmredteam.com
        Address: 2606:4700:3034::6815:5da9
    ```

## nslookup
- Another tool that can be used to look up DNS queries 

## `nslookup` vs. `whois`

* **`nslookup`** queries DNS servers to retrieve technical network data, such as the IP address associated with a domain name, mail server (MX) records, and name server (NS) delegations. It is primarily used for network troubleshooting and verifying that a domain is correctly resolving to its intended server.
* **`whois`** queries registration databases to retrieve ownership metadata, including the registrant, registrar, creation and expiration dates, and administrative contact information. It is used to identify the entity responsible for a domain or IP block rather than its technical connectivity.

### Key Differences

| Feature | `nslookup` | `whois` |
| :--- | :--- | :--- |
| **Primary Purpose** | Technical DNS resolution and record verification. | Domain/IP ownership and registration details. |
| **Data Source** | DNS servers (Name Server records). | Whois databases (Registrar/Registry records). |
| **Returns** | IP addresses, MX, TXT, NS, A, CNAME records. | Owner name, registrar, dates, contact info. |
| **Use Case** | Debugging connectivity, email routing, or DNS propagation. | Identifying domain owners, checking expiration, reporting abuse. |


## dig 
- Short for  : Domain Information Groper 
- Provides a lot of query options and allows you to specify a different DNS server to use 
- Example : Using cloudflare's DNS server `dig @1.1.1.1 tryhackme.com`
```bash
    pentester@TryHackMe$ dig cafe.thmredteam.com @1.1.1.1

    ; <<>> DiG 9.16.21-RH <<>> cafe.thmredteam.com @1.1.1.1
    ;; global options: +cmd
    ;; Got answer:
    ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 16698
    ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1

    ;; OPT PSEUDOSECTION:
    ; EDNS: version: 0, flags:; udp: 4096
    ;; QUESTION SECTION:
    ;cafe.thmredteam.com.		IN	A

    ;; ANSWER SECTION:
    cafe.thmredteam.com.	3114	IN	A	104.21.93.169
    cafe.thmredteam.com.	3114	IN	A	172.67.212.249

    ;; Query time: 4 msec
    ;; SERVER: 1.1.1.1#53(1.1.1.1)
    ;; WHEN: Thu Oct 14 10:44:11 EEST 2021
    ;; MSG SIZE  rcvd: 80
```

## host 
- Another useful tool for querying DNS servers for DNS 
```bash
pentester@TryHackMe$ host cafe.thmredteam.com
cafe.thmredteam.com has address 172.67.212.249
cafe.thmredteam.com has address 104.21.93.169
cafe.thmredteam.com has IPv6 address 2606:4700:3034::ac43:d4f9
cafe.thmredteam.com has IPv6 address 2606:4700:3034::6815:5da9
```
## traceroute
- Traces the route take nby the packets from our system to the target host
- Note that some routers don't respond to the packets sent by traceroute
    - So we don't see the IP address but do see a `*`
    ```bash
    pentester@TryHackMe$ traceroute cafe.thmredteam.com
    traceroute to cafe.thmredteam.com (172.67.212.249), 30 hops max, 60 byte packets
     1  _gateway (192.168.0.1)  3.535 ms  3.450 ms  3.398 ms
     2  * * *
     3  * * *
     4  * * *
     5  * * *
     6  * * *
     7  172.16.79.229 (172.16.79.229)  4.663 ms  6.417 ms  6.347 ms
     8  * * *
     9  172.16.49.1 (172.16.49.1)  6.688 ms 172.16.48.1 (172.16.48.1)  6.671 ms 172.16.49.1 (172.16.49.1)  6.651 ms
    10  213.242.116.233 (213.242.116.233)  96.769 ms 81.52.187.243 (81.52.187.243)  96.634 ms  96.614 ms
    11  bundle-ether302.pastr4.paris.opentransit.net (193.251.131.116)  96.592 ms  96.689 ms  96.671 ms
    12  193.251.133.251 (193.251.133.251)  96.679 ms  96.660 ms  72.465 ms
    13  193.251.150.10 (193.251.150.10)  72.392 ms 172.67.212.249 (172.67.212.249)  91.378 ms  91.306 ms

    ```

# Advanced Searching

| Symbol/Syntax         | Function                                 |
|---                    |   ---                                    |
| "Search prhase"       | Find results with EXACT search phrase  |
| OSINT filetype:pdf    | Find files of type `PDF` related to a certain term   |
|salary site:blog.tryhackme.com | Limit search results to a specific site.  |
| pentest -site:example.com  | Exclude a specific site from results  |
| walkthrough intitle:TryHackMe  | Find pages with a specific term in the page title.  |
| challenge inurl:tryhackme  | Find pages with a specific term in the page URL.   |

## Learn Google Refine Web Search Syntax 
- https://support.google.com/websearch/answer/2466433
- https://tryhackme.com/room/googledorking


# Specialized Search Engines

## WHOIS and DNS related 
### ViewDNS.info
- Offers `Reverse IP lookup` 
- Each webserver uses one or more IP address and it's common across shared hosting servers 
- With shared hosting
    - On IP is shared across different web servers with `different domain names` 
- With `reverse IP lookup`
    - Starting form a domain name or an IP address 
    - You can find the other domain names using specific IP addresses 
- There's advanced DNS services that are free but TryHackMe just focuses on these two
    - https://viewdns.info/
    - https://threatintelligenceplatform.com/

### Threat Intelligence Platofrm 
- You need to konw either the `domain name` or the `IP address` and it'll launch a series of tests from
    - Malware checks 
    - WHOIS and DNS queries 
        - The results are similar ot what we would get from `whois` and `dig` 
        - But the Thread Intelligence Platform presents them in a more readable/visually appealing way 

### Specialized Search Engines 
- Censys 
    - Provides a lot of info about IP addresses and domains 
- Shodan is another option

---

# Password Attacks 
## Password cracking vs guessing
- Tools to be discussed 
    - Hashcat 
    - Jack The Ripper
## Password cracking
- Technique used to discover passwords from encrypted/hashed/plantext data 
- Could be obtained by 
    - Compromised computer 
    - Capturing them from trasmitted data over the network
- The more 'traditional techniques' in pen-testing 
- Main goal 
    - Let attacker escalate to higher privileges and access to a computer system/network
## Password guessing
- Guessing passwords for `online protocols` or `services based on dictionaries` 
### Password Guessing vs. Password Cracking

* **Password guessing** is a technique used to target online protocols and services.
  * **Characteristics:** Considered time-consuming and generates logs for failed login attempts.
  * **Detection & Prevention:** On web-based systems, it often requires a new request for each attempt, making it easily detectable. If the system is designed and configured securely, it may trigger an account lockout.
* **Password cracking** is a technique performed locally or on systems controlled by the attacker.
