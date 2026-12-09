# Framework adapters

The core handler is plain `net/http`. Adapters mount it without
stripping the path prefix — the internal router sees full URLs, so
every feature (including `{provider}` social routes) works everywhere.

## stdlib

```go
a, _ := allauth.New(opts, store)
http.Handle("/accounts/", http.StripPrefix("", a.Handler())) // or just:
http.Handle("/", a.Handler())
```

## Gin

```go
r := gin.Default()
ginadapter.Mount(r, a)

// protect your own routes:
private := a.Middleware()(http.HandlerFunc(myHandler))
r.GET("/private", gin.WrapH(private))
```

## Echo

```go
e := echo.New()
echoadapter.Mount(e, a)

// protect your own routes:
e.GET("/private", echo.WrapHandler(a.Middleware()(myStdHandler)))
```

## Chi

```go
r := chi.NewRouter()
chiadapter.Mount(r, a)

// protect your own routes:
r.With(a.Middleware()).Get("/private", myHandler)
```

## Fiber

Fiber does not use `net/http`; the adapter bridges through
`gofiber/adaptor`:

```go
app := fiber.New()
fiberadapter.Mount(app, a)

// resolving the user inside fiber handlers:
u := a.UserFromSessionID(c.Cookies(a.Config.SessionCookie))
```

## Middleware notes

`a.Middleware()` (net/http style) loads/creates the session, injects
the user and persists session changes — wrap it around your protected
routes. `a.User(r)` resolves the signed-in user for any wrapped
request. Under Fiber, use `a.UserFromSessionID` as shown above.

## Gin route conflict note

`ginadapter.Mount` registers `/accounts/*path`. If your app also
defines `/accounts/...` routes on the same engine, register them before
mounting or pick a different `HTMLPrefix`.
