local http = require "http"
local shortport = require "shortport"
local stdnse = require "stdnse"
local json = require "json"

description = "Identifies and fingerprints Qdrant vector database instances."

-- PORT     STATE SERVICE
-- 6333/tcp open  unknown
-- | qdrant-fingerprint: 
-- |   title: qdrant - vector search engine
-- |   version: 1.15.4
-- |   commit: 20db14f87c861f3958ad50382cf0b69396e40c10
-- |   collections list: 
-- |     Books
-- |     129834
-- |     test_collection
-- |   Books: 
-- |     points_count: 6
-- |     indexed_vectors_count: 0
-- |     config: 
-- |       params: 
-- |         replication_factor: 1
-- |         on_disk_payload: true
-- |         vectors: 
-- |           distance: Dot
-- |           size: 4
-- |         write_consistency_factor: 1
-- |         shard_number: 1
-- |       quantization_config: 
-- |       strict_mode_config: 
-- |         enabled: false
-- |       optimizer_config: 
-- |         default_segment_number: 0
-- |         max_optimization_threads: 
-- |         deleted_threshold: 0.2
-- |         flush_interval_sec: 5
-- |         indexing_threshold: 10000
-- |         vacuum_min_vector_number: 1000
-- |         max_segment_size: 
-- |         memmap_threshold: 
-- |       hnsw_config: 
-- |         ef_construct: 100
-- |         max_indexing_threads: 0
-- |         on_disk: false
-- |         m: 16
-- |         full_scan_threshold: 10000
-- |       wal_config: 
-- |         wal_capacity_mb: 32
-- |         wal_retain_closed: 1
-- |         wal_segments_ahead: 0
-- |     segments_count: 3
-- |     payload_schema: 
-- |     optimizer_status: ok
-- |     status: green
-- |   ...

author = "Summit"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.portnumber("1-65535", "tcp", {"open", "open|filtered"})


action = function(host, port)
    local output = stdnse.output_table()
    
    
    local resp = http.get(host, port, "/")

    if resp.status == 200 then
        local _, json_data = json.parse(resp.body)
        if json_data.title and json_data.version and json_data.commit then
            output["title"] = json_data.title
            output["version"] = json_data.version
            output["commit"] = json_data.commit


            resp = http.get(host, port, "/collections")

            if resp.status == 200 and resp.body then
                local _, json_data = json.parse(resp.body)
                    if json_data["result"] and #json_data["result"]["collections"] > 0 then
                        for _, collection in ipairs(json_data["result"]["collections"]) do
                            output["collections list"] = output["collections list"] or {}
                            table.insert(output["collections list"], collection.name)
                        end
                        for _, collection in ipairs(output["collections list"]) do
                            resp = http.get(host, port, "/collections/" .. collection)

                            if resp.status == 200 and resp.body then
                                local s, json_data = json.parse(resp.body)
                                if json_data["result"] then
                                    output[collection] = json_data["result"]
                                end
                            end
                        end
                    end
            elseif resp.status == 401 and resp.body=="Must provide an API key or an Authorization bearer token" then
                output["authentication"] = resp.body
            end
        end
    end

    return output
end
