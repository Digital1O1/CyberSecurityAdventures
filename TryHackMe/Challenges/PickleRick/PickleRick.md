# [PickleRick](https://tryhackme.com/room/picklerick)

## Things done 
### Inspected website 
Found username : `R1ckRul3s`

### Noticed assets 
In the `head` section there was an `assets` seection 

#### Note : Can use `curl` to get website
```bash
digital101@D101:~$ curl 10.67.130.98
<!DOCTYPE html>
<html lang="en">
<head>
  <title>Rick is sup4r cool</title>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="stylesheet" href="assets/bootstrap.min.css">
  <script src="assets/jquery.min.js"></script>
  <script src="assets/bootstrap.min.js"></script>
  <style>
  .jumbotron {
    background-image: url("assets/rickandmorty.jpeg");
    background-size: cover;
    height: 340px;
  }
  </style>
</head>
<body>

  <div class="container">
    <div class="jumbotron"></div>
    <h1>Help Morty!</h1></br>
    <p>Listen Morty... I need your help, I've turned myself into a pickle again and this time I can't change back!</p></br>
    <p>I need you to <b>*BURRRP*</b>....Morty, logon to my computer and find the last three secret ingredients to finish my pickle-reverse potion. The only problem is,
    I have no idea what the <b>*BURRRRRRRRP*</b>, password was! Help Morty, Help!</p></br>
  </div>

  <!--

    Note to self, remember username!

    Username: R1ckRul3s

  -->
</body>
</html>


```

So we checked out : MACHINE_IP/assets 
- Got directory index

Can also use `Nikto`
- What is it? 
    - A CLI vulnerability scanner that scans web servers for
        1) Dangerous files 
        2) CGIs
        3) Outdated server software 
        4) Other things 

-Nikto output 

```bash
- Nikto v2.6.0
---------------------------------------------------------------------------
+ Target IP:          10.67.130.98
+ Target Hostname:    10.67.130.98
+ Target Port:        80
+ Platform:           Unknown
+ Start Time:         2026-05-04 19:43:06 (GMT-5)
---------------------------------------------------------------------------
+ Server: Apache/2.4.41 (Ubuntu)
+ No CGI Directories found (use '-C all' to force check all possible dirs). CGI tests skipped.
+ [999984] /: Server may leak inodes via ETags, header found with file /, inode: 426, size: 5818ccf125686, mtime: gzip. See: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2003-1418
+ [013587] /: Suggested security header missing: strict-transport-security. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security
+ [013587] /: Suggested security header missing: x-content-type-options. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options
+ [013587] /: Suggested security header missing: referrer-policy. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy
+ [013587] /: Suggested security header missing: permissions-policy. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy
+ [013587] /: Suggested security header missing: content-security-policy. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP
+ [600050] Apache/2.4.41 appears to be outdated (current is at least 2.4.66).
+ [95] /login.php: Cookie PHPSESSID created without the httponly flag. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies
+ [999990] OPTIONS: Allowed HTTP Methods: POST, OPTIONS, HEAD, GET .
+ [006333] /login.php: Admin login page/section found.
+ [007342] /: X-Frame-Options header is deprecated and was replaced with the Content-Security-Policy HTTP header with the frame-ancestors directive. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options
+ [007352] /: The X-Content-Type-Options header is not set. This could allow the user agent to render the content of the site in a different fashion to the MIME type. See: https://www.netsparker.com/web-vulnerability-scanner/vulnerabilities/missing-content-type-header/
+ 8291 requests: 16 errors and 12 items reported on the remote host
+ End Time:           2026-05-04 19:54:05 (GMT-5) (659 seconds)
---------------------------------------------------------------------------
+ 1 host(s) tested

```

- Found stuff about the `login.php` file

To find `Robot.txt`
- Use Gobuster 
- Not sure where to find wordlist so I gave up
- Use this command : `gobuster dir -u <TARGET_URL> -x php,html,css,js,txt,pdf -w <WORDLIST>`

#### Importance of `Robot.txt` file 
- Contains directories that web devs don't want search engines to find and displaying on Google 
- Using them could reveal hidden directories 
    - Typing in `MACHINE_IP/robots.txt` lead to finding : `Wubbalubbadubdub`

### Accessing login page 
- Using both `R1ckRul3s` and `Wubbalubbadubdub` you get access to `command page`
- Use `ls` command and you'll see : `Sup3rS3cretPickl3Ingred.txt`
    - To view contents of txt file and get first clue : `http://MACHINE_IP/Sup3rS3cretPickl3Ingred.txt`


`
mr. meeseek hair
http://10.67.130.98/Sup3rS3cretPickl3Ingred.txt
