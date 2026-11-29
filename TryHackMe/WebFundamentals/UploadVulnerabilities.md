# Note
- Make sure to run OpenVPN when conducting room to connect to website 

---

# Remote Code Execution 
- Done via an upload vulnerability in a web application that's exploited with a program that's written in the same language as the back-end of the website 
    - Or another language the server understands/executes 
    - This is tradititonally done in PHP 
        - But other back end languages like `Python`/`Django`/`Node.js` are other 
## Worth noting 
- In `routed applications`
    - This method of attack becomes more complicated and a lot less likely to happen
    - What is a routed application? 
        - Applications where the routes are `defined programmatically` vs being mapped to the file system
        - Most modern web frameworks are routed programmatically 

## Two basic ways to achieve RCE on a webserver 
1) `Web shells`
    - Could be the only shell available 
2) `Reverse/bind shells `
    - A full featured reverse/bind shell is `ideal for an attacker `
### Generally speaking 
- We're wanting to upload a shell of any sort, then activating it by : 
  1) Forcing the webapp to run the script for us 
  2) Navigating directly to the file if the server allows it

---
# Filtering
## Client vs Server side filtering 
### Client 
- In the context of web applications
    - We're running the `user's browser` as opposed to on the `web server` itself
    - Client-sdie scripts will be ran in your web browser 
- In the context of file uploads 
    - Filtering happens `before the file is uploaded` to the server 
    - Seems like a good idea, but filtering on our computer `is easy to bypass`
- Client side filtering is considered a `highly insecure method` of verifying the uploaded files aren't malicious 

### Server-side
- More difficult to bypass since you don't have the code in front of you
- Since the code is executed on the server 
    - In most cases it's impossible to bypass the filter completely 
    - So we'll have to make a payload to confirm if the filters are in place
        - But we can still execute our code 

## Types of filtering
### Extension Validation 
- File extensions used to ID the contents of a file 
- Filters check for extensions in two ways 
    - Blacklist extensions 
        - Extensions that aren't allowed 
    - Whitelist extensions 
        -    Extensions that are allowed
### File Type Filtering 
- Similar to extension validation but more intensive 
- Still verifies file contents to determine if it's okay to upload or nothing
- File Type Filtering : Two types 
    - `MIME validation` 
        - `M`ultipurpose `I`nternet `M`ail `E`xtension 
            - Types used to ID for files 
        - The MIME type for a file upload is attached `in the header` of the request 
            ![alt text](image.png)
        - MIME types also follow the format `<type>/<subtype>`
        - As shown in the request above 
          - As a legit JPEG image, the MIME type was `image/jpeg`
      - The MIME type for a file can be checked either client/server-side 
    - `Magic number validation`
      - More accurate way of determining contents of a file 
        - But they can be faked though
      - The `magic number` 
        - Refers to a string of bytes at hte beginning of the file contents that IDs the content 
          - UNIX uses this to ID files 
        - Example : PNG file that has the following bytes at the top of the file `89 50 4E 47 0D 0A 1A 0A`
        ![alt text](image-1.png)
      - When dealing with file uploads 
        - It's possible to cehck the magic number of the uploaded files to ensure they're safe 
        - It's not a guaranteed soluiton, but it's more effective vs checking just the file extension 

### File lenght Filtering
- Used to prevent huge files from being uploaded to the server  
- Most cases it won't cause any issues when we upload shells 
  - But keep in mind if a upload form expects a very small file, there could be a lenght filter in place to ensure the requirements are ahered to 

### File Name Filtering
- Files uploaded to a server should be unique 
- Which results in adding a random aspect to the file name 
- File names SHOULD be sanitised upon uploading to ensure it doesn't have any bad characters that could cause problems on the file system when uploaded 
  - Example 
    - Null bytes 
    - Forward slashes on Linux 
    - Control characters like `;` and unicode characters 
- What does this mean?
  - With a experienced admin team, the uploaded files aren't likely to have the same name as we gave them prior to the upload 
  - So you might have to look for it in the shell if you do bypass the content filtering 

### File Content Filtering
- More complicated filtering systems could fullly scan the contents of a uploaded file to ensure it's not spoofing it's extension 
  - MIME type 
  - Magic numbers 
- This is a much more complex proecss vs the majority of the basic filter systems employed 
- Won't be covered in this room 


---

# Bypassing Client-Side Filtering
## Extremely easy to bypass 
- Happens enitrely on a machine that you control 

#### Four easy ways to bypass average client-side file upload filter 
1) Turn off JS in your browser 
   - Useful option if JS isn't needed for basic functionality 
   - Turning JS off prevents the site from working at all
   - An effective way of completely bypassing the client side filter
2) Intercept/modify the incoming page 
   - With `Burpsuite` we can intercept the incoming webpage 
   - Then strip out the JS filter before it runs 
3) Intercept/modify the file upload 
    - The previous two methods work `BEFORE` the webpage is loaded 
    - This method lets the webpage load as normal 
      - But intercepts the file upload `AFTER` is already passed
4) Send the file directly to the upload point 
   - Can use tools like `curl`
   - Posting the data directly to the page that has the code that handles the file upload is another effective method for by passing the client side filter 

##### Methods 2 and 3 will be covered


## Steps taken in this module 
Step 1) Find the upload page
Step 2) Check out the source code and find any basic JS function 
- In this case there's a JS function checking MIME type file uploads 
- MIME type : A identifier for file formats and content formats
    - The filter is using a `whitelist` to exclude any MIME type that isn't `image/jpeg`
Step 3) Burpsuite is used and the page is re-loaded
- To see the server's response
- Right click on the intercepted data 
- SCroll down to `Do intercept` 
- Then select `Response to this request` 
- Then click `forward` to see server's response 
- We can then delete/comment out/ or break the JS function before it loads 
- Clicking on the `forward` button again until the site is loaded and we can upload whatever we want 


![alt text](T0RjAry.png)


#### Burpsuite will not
- By default intercept any external JS files the web page is loading
- If you need to edit a script that's `not` inside the main page that's being loaded 
  - To go options
  - Under `Intercept client requests` 
    - Edit conditions of hte first line to remove `^js$|`
![alt text](95hi6pX.png)

