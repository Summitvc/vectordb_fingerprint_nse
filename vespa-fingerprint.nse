local http = require "http"
local shortport = require "shortport"
local stdnse = require "stdnse"
local json = require "json"

description = "Identifies and fingerprints Vespa instances."

-- PORT      STATE SERVICE
-- 8080/tcp  open  http-proxy
-- | vespa-fingerprint: 
-- |_  version: 8.571.14
-- 19071/tcp open  unknown
-- | vespa-fingerprint: 
-- |_  version: 8.571.14

author = "Summit"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.portnumber("1-65535", "tcp", {"open", "open|filtered"})


action = function(host, port)
    local output = stdnse.output_table()
    
    local resp = http.get(host, port, "/state/v1/version")

    if resp.status == 200 and resp.body then
        local _, json_data = json.parse(resp.body)

        if type(json_data) == "table" and json_data["version"] then
            output["version"] = json_data["version"]
        end
    end

    return output
end
