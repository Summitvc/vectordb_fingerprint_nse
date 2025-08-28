local http = require "http"
local shortport = require "shortport"
local stdnse = require "stdnse"
local json = require "json"

description = "Identifies and fingerprints Weaviate vector database instances."

-- PORT     STATE SERVICE
-- 8080/tcp open  http-proxy
-- | weaviate-fingerprint: 
-- |   version: 1.32.4
-- |   modules: 
-- |     backup-filesystem: 
-- |       backupsPath: /opt/vecterDB/backups
-- |   leaderAddress: 172.17.0.2:8300
-- |   latestConfiguration: 
-- |     
-- |       id: ba53e4f548a0
-- |       address: 172.17.0.2:8300
-- |       suffrage: 0
-- |   classes: 
-- |     Question
-- |     Test1
-- |     Test2
-- |   object count: 10
-- |_  GraphQL introspection: present

author = "Summit"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.portnumber("1-65535", "tcp", {"open", "open|filtered"})


action = function(host, port)
    local output = stdnse.output_table()


    local resp = http.get(host, port, "/v1/.well-known/live")

    if resp.status ~= 200 or #resp.body ~= 0 then
        return nil
    end

    resp = http.get(host, port, "/v1/.well-known/ready")

    if resp.status ~= 200 or #resp.body ~= 0 then
        return nil
    end


    resp = http.get(host, port, "/v1/meta")

        if resp.status == 200 and resp.body then
            local _, json_data = json.parse(resp.body)
            if json_data.version then
                output["version"] = json_data.version
            end
            if json_data.modules and type(json_data.modules) == "table" then
                output["modules"] = json_data.modules
            end
        elseif resp.status == 401 then
            local s, json_data = json.parse(resp.body)
            output["authentication required"] = json_data.message
            return output
        else
            output["/v1/meta"] = "not found"
        end


    resp = http.get(host, port, "/v1/cluster/statistics")

    if resp.status == 200 and resp.body then
        local _, json_data = json.parse(resp.body)
        if json_data.statistics and type(json_data.statistics) == "table" and #json_data.statistics > 0 then
            local stat = json_data.statistics[1]
            if stat.leaderAddress then
                output["leaderAddress"] = stat.leaderAddress
            end
            if stat.raft and stat.raft.latestConfiguration then
                output["latestConfiguration"] = stat.raft.latestConfiguration
            end
        end
    else
        output["/v1/cluster/statistics"] = "not found"
    end


    resp = http.get(host, port, "/v1/schema")

    if resp.status == 200 and resp.body then
        local s, json_data = json.parse(resp.body)
        if json_data.classes and type(json_data.classes) == "table" and #json_data.classes > 0 then
            local classes = {}
            for _, item in ipairs(json_data.classes) do
                if item.class then
                    table.insert(classes, item.class)   
                end
            end
            output["classes"] = classes
        end
    else
        output["/v1/schema"] = "not found"
    end


    resp = http.get(host, port, "/v1/objects")

    if resp.status == 200 and resp.body then
        local _, json_data = json.parse(resp.body)
        if json_data.objects and type(json_data.objects) == "table" then
            output["object count"] = #json_data.objects
        end
    else
        output["/v1/objects"] = "not found"
    end

    
    local query = json.generate({query = [[query IntrospectionQuery {
    __schema {
        queryType {
            name
        }
        mutationType {
            name
        }
        subscriptionType {
            name
        }
        types {
            ...FullType
        }
        directives {
            name
            description
            locations
            args {
                ...InputValue
            }
        }
    }
}

fragment FullType on __Type {
    kind
    name
    description
    fields(includeDeprecated: true) {
        name
        description
        args {
            ...InputValue
        }
        type {
            ...TypeRef
        }
        isDeprecated
        deprecationReason
    }
    inputFields {
        ...InputValue
    }
    interfaces {
        ...TypeRef
    }
    enumValues(includeDeprecated: true) {
        name
        description
        isDeprecated
        deprecationReason
    }
    possibleTypes {
        ...TypeRef
    }
}

fragment InputValue on __InputValue {
    name
    description
    type {
        ...TypeRef
    }
    defaultValue
}

fragment TypeRef on __Type {
    kind
    name
    ofType {
        kind
        name
        ofType {
            kind
            name
            ofType {
                kind
                name
            }
        }
    }
}]]})

    resp = http.post(host, port, "/v1/graphql", {header = {["Content-Type"] = "application/json"}}, nil, query)

    if resp.status == 200 and resp.body then
        output["GraphQL introspection"] = "present"
    end

    return output
end
