local http = require "http"
local shortport = require "shortport"
local stdnse = require "stdnse"
local json = require "json"
local string = require "string"

description = "Identifies and fingerprints Milvus vector database instances."

-- PORT      STATE SERVICE
-- 9091/tcp  open  xmltec-xmlmail
-- | milvus-fingerprint: 
-- |   webui: 
-- |     webui: found
-- |     health endpoint: found
-- |     metrics endpoint: found
-- |     node list endpoint: 
-- |       nodeInfos: 
-- |         
-- |           state: Normal
-- |           address: 172.17.0.2:21123
-- |_          ID: 1
-- 19530/tcp open  unknown
-- | milvus-fingerprint: 
-- |   Milvus: 
-- |     authentication: not enabled
-- |     collections list: 
-- |       customized_setup_3
-- |       customized_setup_1
-- |     customized_setup_3: 
-- |       collectionName: customized_setup_3
-- |       consistencyLevel: Bounded
-- |       enableDynamicField: true
-- |       indexes: 
-- |       aliases: 
-- |       load: LoadStateNotLoad
-- |       functions: 
-- |       shardsNum: 1
-- |       fields: 
-- |         
-- |           name: my_id
-- |           type: Int64
-- |           primaryKey: true
-- |           clusteringKey: false
-- |           description: 
-- |           partitionKey: false
-- |           autoId: false
-- |           nullable: false
-- |           id: 100
-- |         
-- |           name: my_vector
-- |           type: FloatVector
-- |           params: 
-- |             
-- |               value: 5
-- |               key: dim
-- |           clusteringKey: false
-- |           primaryKey: false
-- |           description: 
-- |           partitionKey: false
-- |           autoId: false
-- |           nullable: false
-- |           id: 101
-- |         
-- |           name: my_varchar
-- |           type: VarChar
-- |           params: 
-- |             
-- |               value: 512
-- |               key: max_length
-- |           clusteringKey: false
-- |           primaryKey: false
-- |           description: 
-- |           partitionKey: false
-- |           autoId: false
-- |           nullable: false
-- |           id: 102
-- |       description: 
-- |       partitionsNum: 1
-- |       collectionID: 460427017714926903
-- |       autoId: false
-- |       properties: 
-- |     ...

author = "Summit"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.portnumber("1-65535", "tcp", {"open", "open|filtered"})


action = function(host, port)
    local output = stdnse.output_table()

    ------ webui check -----

    local resp_orig = http.get(host, port, "/")

    if resp_orig.status == 404 and resp_orig.body=="404 page not found" then
        local webui_found = false
        local webui_output = stdnse.output_table()

        local resp = http.get(host, port, "/healthz")
        if resp.status == 200 and resp.body=='OK' then
            webui_output["webui"] = "found"
            webui_output["health endpoint"] = "found"
            webui_found = true
        end
        
        resp = http.get(host, port, "/metrics")
        if resp.status == 200 and string.find(resp.body, "# HELP") or string.find(resp.body, "# TYPE") then
            webui_output["metrics endpoint"] = "found"
            webui_found = true
        end
        
        resp = http.get(host, port, "/management/querycoord/node/list")
        if resp.status == 200 and resp.body then
            local _, json_data = json.parse(resp.body)
            if json_data["nodeInfos"] and type(json_data["nodeInfos"]) == "table" then
                webui_output["node list endpoint"] = json_data
            end
        end

        if webui_found then
            output["webui"] = webui_output
        end
    end

    ----- db check -----
    
    local vectordb_found = false
    local vectordb_output = stdnse.output_table()

    
    if resp_orig.status == 404 and resp_orig.body=='404 page not found' then

        local resp = http.post(host, port, "/v2/vectordb/collections/list", {header = {["Content-Type"] = "application/json"}}, nil, "{}")
        
        if resp.status == 200 and resp.body then
            vectordb_found = true
            vectordb_output["authentication"] = "not enabled"
            local _, json_data = json.parse(resp.body)
            if json_data["data"] and #json_data["data"] > 0 then
                vectordb_output["collections list"] = json_data["data"]
                for _, collection in ipairs(json_data["data"]) do
                    local query = json.generate({collectionName = collection})
                    resp = http.post(host, port, "/v2/vectordb/collections/describe", {header = {["Content-Type"] = "application/json"}}, nil, query)

                    if resp.status == 200 and resp.body then
                        local _, json_data = json.parse(resp.body)
                        if json_data["data"] then
                            vectordb_output[collection] = json_data["data"]
                        end
                    end
                end
            end
        end

    elseif resp_orig.status == 401 and string.find(resp_orig.body, "user hasn't authenticated") then
        vectordb_found = true
        local auth_header = "Bearer root:Milvus"
        
        local resp = http.post(host, port, "/v2/vectordb/collections/list", {header = {["Authorization"] = auth_header, ["Content-Type"] = "application/json"}}, nil, "{}")
        
        if resp.status == 200 and resp.body then
            vectordb_output["authentication"] = "default credentials"
            local _, json_data = json.parse(resp.body)
            if json_data["data"] and #json_data["data"] > 0 then
                vectordb_output["collections list"] = json_data["data"]
                for _, collection in ipairs(json_data["data"]) do
                    local query = json.generate({collectionName = collection})
                    resp = http.post(host, port, "/v2/vectordb/collections/describe", {header = {["Authorization"] = auth_header, ["Content-Type"] = "application/json"}}, nil, query)

                    if resp.status == 200 and resp.body then
                        local _, json_data = json.parse(resp.body)
                        if json_data["data"] then
                            vectordb_output[collection] = json_data["data"]
                        end
                    end
                end
            end
        else
            vectordb_output["authentication"] = "enabled"
        end
    
    end

    if vectordb_found then
        output["Milvus"] = vectordb_output
    end

    --- attu client check ---

    if resp_orig.status == 200 and string.find(resp_orig.body, "Attu, the best milvus management tool") and string.find(resp_orig.body, "<title>Attu</title>") then
        output["attu"] = "found"
    end

    return output
end
