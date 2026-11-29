# [HTTP in Detail](https://tryhackme.com/room/httpindetail)

## What is HTTP?
- HyperText Transfer Protocol
- HTTP 
    - Set of rules used for communicating with web servers for trasmitting webpage data 
        - I.e : HTML/Images/Videos

## What is HTTPS
- HyperText Transfer Protocol SECURE 
- Big difference : `Encryption`
    - Stops people from seeing data you're receiving/sending
    - Also gives assurance you're tlaking to the right web server and not something impersonating it

---

# Requests And Responses
## When accessing a website 
- Your browser needs to make requests to the web server for assets like :
    1) HTML
    2) Images
- Then download the responses 
- Before doing that, we need to tell the browser specifically how/where to access these resources 
    - This is where URLs will help
## What is a URL? (Uniform Resource Locator)
- Mainly a instruction on how to access a resource on the internet 
- The screenshot below shows what a URL looks like with all it's features 
    ![alt text](Screenshot_20260519_194842.png)
### Scheme
- Instructs which portocol to use for accessing resources like
    1) HTTP
    2) HTTPS
    3) FTP
### User
- Some services need authentication to log in
- Can put username/password in the URL to log in
### Host 
- The domain name or IP address of the server you want to access
### Port
- The port you want to connect to
- Typically port 80 for HTTP 
- Typically 443 for HTTPS
- But can be hosted on any port between 1 - 65535
### Path 
- Name of file/location of the resource you're trying to access 

### Query String 
- Extra info that can be sent to the requested path 
- Example : `/blog?id=1`
    - Tells the blog path you want to receive the blog article with the ID of 1 

### Fragment
- Reference to a location on the actual page requested 
- Commonly used for pages with long content 
    - Can also have a certain part of the page directly linked to it so it's viewable to the user as soon as they access the page

---

## Making a request 
### Request a web server with just one line 
- `GET/HTTP/1.1`
  ![alt text](Screenshot 2026-05-28 204948.png)
### For a richer web experience 
- Need to send other data as well
    - With the other data being `headers`
    - Headers 
        - Contain extra info to give web server you're communicating with
#### Example request 
![alt text](<Screenshot 2026-05-28 205303.png>)

##### Breakdown of each line in this request 
###### Line 1 
- This request sends the `GET` method 
- Requests home page with `/` 
- Tells web server we're using `HTTP protocol version 1.1`
###### Line 2 
- Tells web server we want the website : `tryhackme.com`
###### Line 3
- Tell web serve we're using Firefox version 87 browser 
###### Line 4
- Tell the web  server the web page that referred us to this one is : `https://tryhackme.com`
###### Line 5
- HTTP request  always end with a `blank line` 
- Informs the web server the request has finished  
 
#### Example response 

![alt text](<Screenshot 2026-05-28 211636.png>)

##### Breakdown of each line in this request 
###### Line 1 
- HTTP 1.1 --> The version of the HTTP protcol the server uses 
- HTTP Status code : `200 okay` 
  - Meaning the request has completed successfully 
###### Line 2 
- Tells us the web server software/version number
###### Line 3 
- Current date/time/timezone of web server 
###### Line 4 
- Content type header : tells client what info is going to be sent 
  - Like :
    - HTML
    - Images
    - Videos 
    - PDFs
    - XML
###### Line 5 
- Content-length : tells client how long the response is 
- Is a way to confirm no data is missing

###### Line 6
- HTTP response has a blank line to confirm the end of the HTTP response 
###### Line 7 - 14
- The info that's been requested 
- In this case, the homepage

---

## HTTP Methods
### What are they?
- A way for the client to show their intended action when making a HTTP request 
- There's a ton out there but we're going to cover the most common ones 

#### Get 
- Get info from web server 

#### POST
- Used for submitting data to the web server 
- And potentially making new records 

#### PUT
- Used for submitting data to a web server to update info

#### DELETE 
- To delete info/records from a web server 

--- 

## HTTP Status Code Ranges

| Range       | Category                | Description                                                                                                 |
| ----------- | ----------------------- | ----------------------------------------------------------------------------------------------------------- |
| **100–199** | Informational Responses | The server received part of the request and the client should continue sending the rest. Rarely used today. |
| **200–299** | Success                 | The request was successfully processed.                                                                     |
| **300–399** | Redirection             | The client is redirected to another resource or URL.                                                        |
| **400–499** | Client Errors           | The request from the client was incorrect or invalid.                                                       |
| **500–599** | Server Errors           | The server failed while processing a valid request.                                                         |

---

# Common HTTP Status Codes

## Success Codes

| Code    | Name    | Meaning                                  |
| ------- | ------- | ---------------------------------------- |
| **200** | OK      | The request completed successfully.      |
| **201** | Created | A new resource was successfully created. |

---

## Redirection Codes

| Code    | Name              | Meaning                                               |
| ------- | ----------------- | ----------------------------------------------------- |
| **301** | Moved Permanently | The resource has permanently moved to a new location. |
| **302** | Found             | Temporary redirect to another location.               |

---

## Client Error Codes

| Code    | Name               | Meaning                                                   |
| ------- | ------------------ | --------------------------------------------------------- |
| **400** | Bad Request        | The request was malformed or missing required data.       |
| **401** | Not Authorized     | Authentication is required before accessing the resource. |
| **403** | Forbidden          | Access is denied even if authenticated.                   |
| **405** | Method Not Allowed | The HTTP method used is not supported for the resource.   |
| **404** | Page Not Found     | The requested resource does not exist.                    |

---

## Server Error Codes

| Code    | Name                  | Meaning                                                       |
| ------- | --------------------- | ------------------------------------------------------------- |
| **500** | Internal Server Error | The server encountered an unexpected issue.                   |
| **503** | Service Unavailable   | The server is overloaded or temporarily down for maintenance. |

---

# Quick Memory Tips

* **2xx = Success**
* **3xx = Redirect**
* **4xx = Client made a mistake**
* **5xx = Server made a mistake**
* **404 = Missing page**
* **500 = Broken server**
* **403 vs 401**

  * **401** = "Who are you?"
  * **403** = "I know who you are, but you still can't enter."

---

# Helpful Resource

* **http.cat** — Visual examples of HTTP status codes using cat images.

---

# Headers 

## What are they
- Additional bits of data you can send to the webserver when making requests 
- Despite no headers are needed when making a request, it'll make it difficult to view a website properly 

## Common request headers 
- These types of headers are sent from the client (typically the browser) to the server 

### Host 
- Some servers host multiple websites 
- By providing the host headers can determine which one you'll need
    - If not, you'll get the receive the default website for the server 

### User-Agent 
- This is the browser software/version number 
- Telling the web server your browser software
    - It helps with formatting the website properly and also some HTML elements, JS and CSS elements

### Content-Length
- Tells the web server how much dat to expect in the web requests 
- This is done so the server can ensure it's not missing any data 

### Accept-Encoding
- Tells web server what type of compression methods the browser supports so the data can be made smaller for transmitting over the internet 

## Common Response Headers 
- Type of headers returned to the client from the server after a request 

### Set-Cookie 
- Info to store which gets sent back to the server on each request 

### Cache-control 
- How long to store content of the response in the browser's cache before it requests it again 

### Content-type 
- Tells client what type of data is being returned 
    - HTML
    - CSS
    - JavaScript
    - Image
    - PDF
    - Video
- Using the content type header the browser then knows how to process the data 


### Content-Encoding 
- What method that's been used to compress the data to make it smaller when it comes to sending it over the internet 


---

# OWASP API Security 

## APIs
### What are they?
- Middleware that facilitates the communication of two software components 
- Utilizes a set of protocols and definitions 
### The significance of APIs 
- They are the building block for developing complex/enterprise-level applications

## Vulnerability 1 : Broken Object Level Authentication (BOLA)
### Typically 
- API endpoints used as a common way to retrieve and manipulate data through object identifiers 
### BOLA 
- Refers to Insecure Direct Object Reference (IDOR) 
- Creates scenario where the user uses the `input functionality` and `gets access to the resouces they're not authorized to access`
### Likely impact 
- Data leakage 
- Account takeovers 

### Mitiation Measures 
- Authorizations that rely on user policies and hierarchies should be implemented 
- Strict access control methods used to check if logged-in users are authorized to perform specific actions 
- Promote using completely random values for strong encryption/decryption mechanisms for nearly impossible to predict tokens
