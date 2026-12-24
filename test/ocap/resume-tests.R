## the tests run by resume.R

tests$`off by default` <- function() {
    sv <- serve(character())
    k <- open_session(sv)
    check("CMD_OCinit has one parameter", k$npars == 1L)
    drop(k)
    check("the session ends with its connection", wait_for(function() !running(k$pid)))
    check(".Rserve.done was run", file.exists(sv$f("done")))
    finish(sv, k$pid)
}

tests$`resume after a drop` <- function() {
    sv <- serve(on_)
    k <- open_session(sv)
    check("CMD_OCinit has a token and an address", k$npars == 6L && nchar(k$token) == 64L && file.exists(k$addr))
    check("others can't use the socket",
          all(format(file.mode(c(k$addr, dirname(k$addr)))) == "700"))
    value(k, "x <- 'kept'")
    drop(k)
    Sys.sleep(1)
    n <- resume(sv, k)
    check("the session can be resumed", n$ok)
    check("with the same capabilities", identical(n$cap, k$cap))
    check("the server says how many messages it had", n$srv_received == 2 && n$srv_sent == k$received)
    check("and that no call is pending", n$srv_pending == 0)
    check("the workspace is still there", has(value(n, "x"), "kept"))
    check("in the same process", has(value(n, "as.character(Sys.getpid())"), as.character(k$pid)))
    drop(n)
    check("and once more", { n2 <- resume(sv, n); n2$ok && has(value(n2, "x"), "kept") })
    check("the token is not in the log",
          !any(grepl(k$token, readLines(sv$f("log")), fixed = TRUE)))
    finish(sv, k$pid)
}

tests$`wrong token` <- function() {
    sv <- serve(on_)
    k <- open_session(sv)
    bad <- paste0(if (substr(k$token, 1, 1) == "0") "1" else "0", substring(k$token, 2))
    check("refused while connected", !resume(sv, k, token = bad)$ok)
    n <- reach(sv, k)
    put(n, message_(OCcall, call1(k$cap, "1"), 1L))
    check("a call is refused", is.null(get_msg(n)))
    silent <- reach(sv, k)
    check("the session is not disturbed", has(value(k, "'fine'"), "fine"))
    drop(k)
    check("refused after a drop", !resume(sv, k, token = bad)$ok)
    n <- resume(sv, k)
    check("the right token still works", n$ok && has(value(n, "'fine'"), "fine"))
    finish(sv, k$pid)
}

tests$`output while there is no client` <- function() {
    sv <- serve(on_)
    k <- open_session(sv)
    id <- ask(k, "for (i in 1:5) { cat('line', i, '\\n'); Sys.sleep(0.3) }; 'result'")
    first <- get_msg(k)
    check("the first line arrives", has(first, "line 1"))
    drop(k)
    Sys.sleep(2.5)
    n <- resume(sv, k)
    l <- until(n, id)
    txt <- unlist(lapply(l, function(m) strings(m$body)))
    check("all other lines arrive once and in order",
          identical(as.integer(sub(".*line ([0-9]).*", "\\1", grep("line", txt, value = TRUE))), 2:5))
    check("then the result of the call", has(l[[length(l)]], "result"))
    finish(sv, k$pid)
}

tests$`resume while R is computing` <- function() {
    sv <- serve(on_)
    k <- open_session(sv)
    id <- ask(k, "for (i in 1:20) { cat('line', i, '\\n'); Sys.sleep(0.2) }; 'result'")
    get_msg(k)
    n <- resume(sv, k) # the old connection still looks fine to the server
    check("R lets the client in when it prints", n$ok)
    check("the old connection is closed", { while (!is.null(m <- get_msg(k))) {}; TRUE })
    l <- until(n, id)
    check("the output goes on", sum(vapply(l, has, NA, "line")) >= 15L)
    check("and the call completes", has(l[[length(l)]], "result"))
    finish(sv, k$pid)
}

tests$`a client that does not read` <- function() {
    sv <- serve(c(on_, "oc.resume.buffer 20000000"))
    k <- open_session(sv)
    code <- "for (i in 1:300) cat(strrep('x', 10000), '\\n'); 'result'"
    value(k, code); each <- k$received - 1 # how many messages this makes
    id <- ask(k, code)
    Sys.sleep(1) # R waits now, since the socket is full
    n <- resume(sv, k, received = 0)
    check("another one can take over", n$ok)
    l <- until(n, id, 20)
    check("and gets the result", has(l[[length(l)]], "result"))
    check("of all messages", n$received == 1 + 2 * each)
    finish(sv, k$pid)
}

tests$`more output than is kept` <- function() {
    sv <- serve(c(on_, "oc.resume.buffer 2000"))
    k <- open_session(sv)
    id <- ask(k, "for (i in 1:100) { cat(sprintf('line %03d\\n', i)); if (i == 1) Sys.sleep(1) }; 'result'")
    get_msg(k)
    drop(k)
    Sys.sleep(2)
    n <- resume(sv, k)
    l <- until(n, id)
    check("the first message says that some are missing", l[[1L]]$dropped && l[[1L]]$id > 1)
    check("the numbers add up", l[[1L]]$id + length(l) - 1L == 100L)
    check("the latest are there", has(l[[length(l) - 1L]], "line 100") && has(l[[length(l)]], "result"))
    big <- value(n, "strrep('y', 5000)")
    check("a message larger than that is sent", length(big$body) > 5000L)
    drop(n)
    n2 <- resume(sv, n, received = n$received - 1)
    m <- get_msg(n2)
    check("but not again", m$dropped && m$id == 1)
    finish(sv, k$pid)
}

tests$`input` <- function() {
    sv <- serve(on_)
    k <- open_session(sv)
    id <- ask(k, "a <- readline('first? '); b <- readline('second? '); paste(a, b)")
    check("R asks", has(m <- get_msg(k), "first?"))
    drop(k)
    Sys.sleep(1)
    n <- resume(sv, k, received = k$received - 1) # as if it had not arrived
    check("the question is asked again", { m <- get_msg(n); m$cmd == MSG && has(m, "first?") })
    check("calls are served meanwhile", has(value(n, "'nested'"), "nested"))
    reply(n, m, "one")
    check("the next question comes", has(m2 <- get_msg(n), "second?"))
    drop(n)
    n2 <- resume(sv, n, received = 0)
    l <- list()
    repeat {
        l <- c(l, list(m <- get_msg(n2)))
        if (is.null(m) || has(m, "second?")) break
    }
    q <- Filter(function(m) has(m, "first?"), l)
    check("a question that was answered needs no answer", length(q) == 1L && q[[1L]]$cmd == SEND)
    reply(n2, m, "two")
    l <- until(n2, id)
    check("R gets both answers", has(l[[length(l)]], "one two"))
    finish(sv, k$pid)
}

tests$`linger` <- function() {
    sv <- serve(c("oc.resume enable", "oc.resume.linger 2"))
    k <- open_session(sv)
    ask(k, "{ Sys.sleep(5); 'result' }")
    Sys.sleep(0.5)
    drop(k)
    Sys.sleep(5.3)
    check("time spent computing does not count", running(k$pid))
    check("the session ends after the linger time", wait_for(function() !running(k$pid), 6))
    check(".Rserve.done was run", file.exists(sv$f("done")))
    check("the socket is gone", !file.exists(k$addr))
    k <- open_session(sv)
    n <- resume(sv, k, linger = 60)
    drop(n)
    Sys.sleep(4)
    check("a client can ask for a longer time", running(k$pid))
    n <- resume(sv, k, linger = 1)
    drop(n)
    check("or a shorter one", n$ok && wait_for(function() !running(k$pid), 5))
    finish(sv, k$pid)
}

tests$`a client that never calls` <- function() {
    sv <- serve(on_)
    k <- connect(sv$port); init(k); pid <- NULL
    kids <- function() as.integer(system2("pgrep", c("-P", sv$pid), stdout = TRUE))
    check("it has a session", length(pid <- kids()) == 1L)
    drop(k)
    check("which ends with its connection", wait_for(function() !running(pid)))
    finish(sv, pid)
}

tests$`forked processes` <- function() {
    sv <- serve(on_)
    k <- open_session(sv)
    ask(k, "j <- parallel::mcparallel({ for (i in 1:8) { cat('child', i, '\\n'); Sys.sleep(0.2) }; 'done' }); 'started'")
    l <- until(k); before <- k$received
    m <- get_msg(k)
    check("their output is marked", has(m, "child") && m$id == 2^32 - 1 && k$received == before)
    drop(k)
    Sys.sleep(1)
    n <- resume(sv, k)
    check("the session goes on", n$ok)
    l <- { ask(n, "parallel::mccollect(j)[[1]]"); until(n) }
    check("and so do they", has(l[[length(l)]], "done"))
    finish(sv, k$pid)
}

tests$`compute process` <- function() {
    sv <- serve(on_, c('comp <- quote({ e2 <- Rserve:::ocap(ev, "ev2"); e2 })',
                       'oc.init <- function() Rserve:::ocap(function(code) if (code == "fork")',
                       '  .Call(Rserve:::Rserve_fork_compute, comp) else ev(code), "ev")'))
    k <- open_session(sv)
    m <- value(k, "fork")
    ctl <- k$cap
    s <- strings(m$body); k$cap <- regmatches(s, regexpr("@[0-9A-Za-z_.]{28}", s))[1L]
    check("the compute process has a capability", !is.na(k$cap))
    cpid <- as.integer(tail(strings(value(k, "as.character(Sys.getpid())")$body), 1L))
    id <- ask(k, "for (i in 1:8) { cat('line', i, '\\n'); Sys.sleep(0.3) }; readline('go on? ')")
    get_msg(k)
    drop(k)
    Sys.sleep(1)
    n <- resume(sv, k); t0 <- Sys.time()
    check("resumed at once although R computes", n$ok)
    check("the call is pending", n$srv_pending == 1)
    n$cap <- ctl
    check("the control process answers", has({ l <- { ask(n, "'control'"); until(n) }; l[[length(l)]] }, "control"))
    drop(n)
    Sys.sleep(2.5)
    n2 <- resume(sv, n)
    repeat { m <- get_msg(n2); if (is.null(m) || m$cmd >= MSG && m$cmd < MSG + 0x1000) break }
    check("a question of the compute process waits", has(m, "go on?"))
    reply(n2, m, "yes")
    l <- until(n2, id)
    check("the call completes", has(l[[length(l)]], "yes"))
    ## the time the compute process is busy does not count
    n2$cap <- k$cap
    ask(n2, "Sys.sleep(5)"); Sys.sleep(0.3)
    drop(n2)
    n3 <- resume(sv, n2, linger = 2); drop(n3)
    Sys.sleep(4)
    check("a busy compute process keeps the session", running(k$pid) && running(cpid))
    check("then both end", wait_for(function() !running(k$pid) && !running(cpid), 8))
    finish(sv, k$pid, cpid)
}
