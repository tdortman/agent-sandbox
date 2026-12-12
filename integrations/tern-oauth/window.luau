--!strict

local function localTerminal(cx: WindowCx, id: number): boolean
    local pane = cx.session:pane(id)
    if not pane or (pane.kind ~= "terminal" and pane.kind ~= "agent") then
        return false
    end
    -- A floating pane need not belong to the current session's host.
    for _, host in cx.hosts:list() do
        if host.kind == "local" and table.find(host.panes, id) then
            return true
        end
    end
    return false
end

tern.route.link(function(link, cx)
    local url = link.url
    local query = url:match("^https?://[^?#]+%?([^#]+)")
    if not query or not ("&" .. query):find("&redirect_uri=", 1, true) then
        return nil
    end

    local pane = link.pane
    if tern.runtime.os ~= "linux" or not pane or not localTerminal(cx, pane) then
        return nil
    end

    local argv = { "tern", "process", string.format("%.0f", pane), "--window", cx:window_key(), "--json" }
    tern.process.run(argv, { timeout_ms = 5000 }, function(result, window)
        if not window then return end
        local ok, process = pcall(tern.json.decode, result.stdout)
        if result.status ~= 0 or not ok or type(process) ~= "table" or process.pane ~= pane then
            window:toast("error", "Could not identify the OAuth link's terminal", result.stderr)
            return
        end
        local foreground = process.foreground
        if not foreground then
            window:open(url)
            return
        end
        if type(foreground) ~= "table" or type(foreground.pid) ~= "number" or not localTerminal(window, pane) then
            window:toast("error", "Could not identify the OAuth link's foreground process")
            return
        end

        local open = { "agent-sandbox-dbus-proxy", "open", tostring(foreground.pid), url }
        local started = pcall(tern.process.run, open, nil, function(opened: ProcessResult, current: WindowCx?)
            if not current then return end
            if opened.status == 3 then
                current:open(url)
            elseif opened.status ~= 0 then
                current:toast("error", "Could not open sandbox OAuth link", opened.stderr)
            end
        end)
        if not started then
            window:toast("error", "Could not start agent-sandbox-dbus-proxy", "Check Tern's PATH")
        end
    end)
    return { handled = true }
end)
