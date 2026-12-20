# Framework adapters

The core handler is plain `net/http`. Adapters mount it without
stripping the path prefix — the internal router sees full URLs, so
every feature (including `{provider}` social routes) works everywhere.

## stdlib

```go
a, _ := allauth.New(opts, store)
mux := http.NewServeMux()
mux.Handle("/accounts/", a.Handler())
mux.Handle("/api/auth/", a.Handler())

mux.Handle("/private", a.RequireUser()(http.HandlerFunc(myHandler)))
```

## Gin

```go
r := gin.Default()
ginadapter.Mount(r, a)

// protect your own routes:
r.GET("/private", ginadapter.RequireUser(a), func(c *gin.Context) {
    user := a.User(c.Request)
    // ...
})
```

## Echo

```go
e := echo.New()
echoadapter.Mount(e, a)

// protect your own routes:
e.GET("/private", myHandler, echo.WrapMiddleware(a.RequireUser()))
// inside: user := a.User(c.Request())
```

## Chi

```go
r := chi.NewRouter()
chiadapter.Mount(r, a)

// protect your own routes:
r.With(a.RequireUser()).Get("/private", myHandler)
```

## Fiber

Fiber does not use `net/http`; the adapter bridges through
`gofiber/adaptor`:

```go
app := fiber.New()
fiberadapter.Mount(app, a)

// resolving the user inside fiber handlers:
u := fiberadapter.User(c, a) // nil when signed out
```

## The two middlewares

| | Anonymous visitor |
| --- | --- |
| `a.Middleware()` | Passes through; `a.User(r)` returns `nil`. Use it for pages that merely look different when signed in. |
| `a.RequireUser()` | Browsers go to the login page and return afterwards. Requests that do not accept HTML get a 401 JSON error. |

`a.User(r)` only works on routes wrapped in one of them. Gin has its own
versions: `ginadapter.Middleware(a)` and `ginadapter.RequireUser(a)`.

## Gin route conflict note

`ginadapter.Mount` registers `/accounts/*path`. If your app also
defines `/accounts/...` routes on the same engine, register them before
mounting or pick a different `HTMLPrefix`.
