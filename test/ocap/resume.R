## Tests of resuming sessions in object-capability mode ("oc.resume")
##
##   Rscript resume.R [path/to/Rserve [pattern]]
##
## Each test starts a server of its own on a local port and talks QAP to it
## directly, so only base R and the Rserve package are needed (for
## Rserve:::ocap in the server). Unix only: R has no client for local sockets,
## so the connections to resume on are made by the small relay relay.py
## (python3), which connects a local port to a local socket.

args <- commandArgs(TRUE)
exe <- if (length(args)) args[1L] else system.file("libs", "Rserve", package = "Rserve")
pattern <- if (length(args) > 1L) args[2L] else ""
stopifnot(file.exists(exe))
exe <- normalizePath(exe)
Sys.setenv(R_HOME = R.home(), R_LIBS = dirname(dirname(dirname(exe))))
here <- dirname(normalizePath(sub("^--file=", "", grep("^--file=", commandArgs(), value = TRUE))[1L]))

OCinit <- 0x434f7352; OCcall <- 0x0f; OCresume <- 0x0e
OK <- 0x10001; ERR <- 0x7f010002 # an R error
SEND <- 0x21000; MSG <- 0x22000

## -- checks and waiting --
failed <- 0L; count <- 0L
check <- function(what, ok) {
    count <<- count + 1L
    if (!isTRUE(ok)) failed <<- failed + 1L
    cat(if (isTRUE(ok)) "  ok    " else "  FAILED", what, "\n")
}
wait_for <- function(cond, secs = 10) {
    end <- Sys.time() + secs
    while (!(ok <- isTRUE(cond())) && Sys.time() < end) Sys.sleep(0.05)
    ok
}
alive <- function(pid) tools::pskill(pid, 0L)
## a zombie counts as gone (the server collects its children only now and then)
running <- function(pid) {
    st <- suppressWarnings(system2("ps", c("-o", "stat=", "-p", pid), stdout = TRUE))
    length(st) && !grepl("^Z", trimws(st[1L]))
}

## -- QAP --
int <- function(x) writeBin(as.integer(x), raw(), endian = "little")
u32 <- function(r) sum(as.integer(r) * 256^(0:3))
par <- function(type, data) c(as.raw(type), int(length(data))[1:3], data)
cstr <- function(s, pad = as.raw(0)) {
    r <- c(charToRaw(s), as.raw(0))
    c(r, rep(pad, (4 - length(r)) %% 4))
}
str1 <- function(s) par(34, cstr(s, as.raw(1)))         # XT_ARRAY_STR
sexp <- function(x) par(10, x)
call1 <- function(cap, arg) # XT_LANG_NOTAG of the capability and a string
    sexp(par(22, c(str1(cap), str1(arg))))
message_ <- function(cmd, payload, id = 0L)
    c(int(cmd), int(length(payload)), int(id), int(0L), payload)
## the strings in an encoded object, enough for the messages used here
strings <- function(r) {
    r[r == as.raw(1)] <- as.raw(0)
    ok <- as.integer(r) >= 32L & as.integer(r) < 127L
    runs <- rle(ok); end <- cumsum(runs$lengths); start <- end - runs$lengths + 1L
    unlist(Map(function(a, b) rawToChar(r[a:b]), start[runs$values], end[runs$values]))
}
has <- function(m, s) !is.null(m) && any(grepl(s, strings(m$body), fixed = TRUE))
pars <- function(r) { # list of parameters, all types are assumed to be short
    l <- list()
    while (length(r) >= 4L) {
        n <- u32(c(r[2:4], as.raw(0)))
        l <- c(l, list(list(type = as.integer(r[1L]), data = r[4L + seq_len(n)])))
        r <- r[-seq_len(4L + n)]
    }
    l
}

## -- connections: an environment with the socket and what was received --
connect <- function(port, timeout = 10) {
    con <- NULL
    wait_for(function() !is.null(con <<- tryCatch(suppressWarnings(
        socketConnection(port = port, open = "r+b", blocking = TRUE, timeout = timeout)),
        error = function(e) NULL)))
    if (is.null(con)) stop("cannot connect to port ", port)
    list2env(list(con = con, received = 0, id = 0L), parent = emptyenv())
}
get_msg <- function(k, timeout = 10) { # NULL if there is none
    if (!isTRUE(socketSelect(list(k$con), FALSE, timeout))) return(NULL)
    h <- tryCatch(suppressWarnings(readBin(k$con, "raw", 16L)), error = function(e) raw())
    if (length(h) < 16L) return(NULL)
    n <- u32(h[5:8]); body <- raw()
    while (length(body) < n) {
        x <- readBin(k$con, "raw", n - length(body))
        if (!length(x)) return(NULL)
        body <- c(body, x)
    }
    m <- list(cmd = u32(h[1:4]), id = u32(h[9:12]), body = body)
    m$dropped <- m$cmd == SEND && n == 0
    k$received <- k$received + if (m$cmd == OCinit) 0 else if (m$dropped) m$id
                               else if (m$id == 2^32 - 1) 0 else 1
    m
}
put <- function(k, m) { writeBin(m, k$con); flush(k$con) }
ask <- function(k, code) { # call the capability "ev" which evaluates code
    k$id <- k$id + 1L
    put(k, message_(OCcall, call1(k$cap, code), k$id))
    k$id
}
reply <- function(k, m, s) put(k, message_(m$cmd + 0x10000, sexp(str1(s)), 0L))
## messages up to the response
until <- function(k, id = k$id, timeout = 10) {
    l <- list()
    repeat {
        m <- get_msg(k, timeout)
        if (is.null(m)) return(c(l, list(NULL)))
        l <- c(l, list(m))
        if (m$cmd %in% c(OK, ERR) && m$id == id) return(l)
    }
}
value <- function(k, code) { # the response to a call
    ask(k, code); l <- until(k); l[[length(l)]]
}
init <- function(k) { # read CMD_OCinit
    m <- get_msg(k)
    if (is.null(m) || m$cmd != OCinit) return(FALSE)
    p <- pars(m$body)
    k$npars <- length(p)
    s <- strings(p[[1L]]$data); s <- s[nchar(s) >= 28L]
    k$cap <- regmatches(s, regexpr("@?[0-9A-Za-z_.]{28}", s))[1L]
    if (length(p) == 6L) {
        zstr <- function(r) rawToChar(r[seq_len(match(as.raw(0), r) - 1L)])
        k$token <- zstr(p[[2L]]$data); k$addr <- zstr(p[[3L]]$data)
        k$srv_received <- u32(p[[4L]]$data); k$srv_sent <- u32(p[[5L]]$data)
        k$srv_pending <- u32(p[[6L]]$data)
    }
    TRUE
}

## -- the server --
free_port <- function() {
    repeat {
        port <- 20000L + sample.int(10000L, 1L)
        s <- tryCatch(suppressWarnings(serverSocket(port)), error = function(e) NULL)
        if (!is.null(s)) { close(s); return(port) }
    }
}
serve <- function(settings, code = "") {
    d <- tempfile("resume"); dir.create(d, mode = "0700")
    port <- free_port()
    f <- function(x) file.path(d, x)
    writeLines(c('ev <- function(code) eval(parse(text = code), globalenv())',
                 'oc.init <- function() Rserve:::ocap(ev, "ev")',
                 sprintf('.Rserve.done <- function() cat("done", file = "%s")', f("done")),
                 code), f("init.R"))
    writeLines(c(paste("port", port), "qap.oc enable", "oob enable", "console.oob enable",
                 "console.input enable", "daemon disable", settings,
                 paste("pid.file", f("pid")), paste("source", f("init.R"))), f("conf"))
    system2(exe, c("--RS-conf", f("conf"), "--no-save"), stdout = f("log"), stderr = f("log"), wait = FALSE)
    if (!wait_for(function() file.exists(f("pid")) && length(readLines(f("pid"))) > 0L))
        stop("the server did not start: ", paste(readLines(f("log")), collapse = "\n"))
    list(port = port, dir = d, pid = as.integer(readLines(f("pid"))[1L]), f = f)
}
open_session <- function(sv) {
    k <- connect(sv$port)
    if (!init(k)) stop("no CMD_OCinit: ", paste(readLines(sv$f("log")), collapse = "\n"))
    m <- value(k, "as.character(Sys.getpid())")
    k$pid <- as.integer(tail(strings(m$body), 1L))
    k
}
## connects to the address of session k as a new client
reach <- function(sv, k) {
    f <- tempfile("port", sv$dir)
    system2("python3", c("-I", file.path(here, "relay.py"), f, k$addr), wait = FALSE)
    if (!wait_for(function() file.exists(f))) stop("the relay did not start")
    connect(scan(f, 0L, quiet = TRUE))
}
request <- function(token, received = 0, linger = 0)
    message_(OCresume, c(par(4, c(charToRaw(token), raw(4))), par(1, int(received)), par(1, int(linger))))
resume <- function(sv, k, received = k$received, linger = 0, token = k$token) {
    n <- reach(sv, k)
    put(n, request(token, received, linger))
    n$received <- received
    n$ok <- init(n)
    n$id <- k$id
    n
}
finish <- function(sv, ...) {
    for (p in c(...)) if (alive(p)) tools::pskill(p, tools::SIGKILL)
    if (alive(sv$pid)) tools::pskill(sv$pid, tools::SIGKILL)
    unlink(sv$dir, recursive = TRUE)
}
drop <- function(k) close(k$con)
on_ <- c("oc.resume enable", "oc.resume.linger 60")

tests <- list()
source(file.path(here, "resume-tests.R"), local = TRUE)
for (n in grep(pattern, names(tests), value = TRUE)) {
    cat(n, "\n")
    tryCatch(tests[[n]](), error = function(e) check(paste("no error:", conditionMessage(e)), FALSE))
    closeAllConnections()
}
cat(count, "checks,", failed, "failed\n")
if (failed) quit("no", 1L)
