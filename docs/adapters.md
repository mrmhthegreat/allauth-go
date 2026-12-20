# Frameworks

allauth-go is a standard `http.Handler`. With `net/http` you mount it
directly, and small adapters do the same for other frameworks.

## Mount the routes

=== "net/http"

    ```go
    mux := http.NewServeMux()
    mux.Handle("/accounts/", a.Handler())
    mux.Handle("/api/auth/", a.Handler())

    mux.Handle("/private", a.RequireUser()(http.HandlerFunc(private)))
    ```

=== "Gin"

    ```go
    import ginadapter "github.com/mrmhthegreat/allauth-go/adapter/gin"

    r := gin.Default()
    ginadapter.Mount(r, a)

    r.GET("/private", ginadapter.RequireUser(a), func(c *gin.Context) {
    	c.String(http.StatusOK, "Hello %s", a.User(c.Request).Username)
    })
    ```

=== "Chi"

    ```go
    import chiadapter "github.com/mrmhthegreat/allauth-go/adapter/chi"

    r := chi.NewRouter()
    chiadapter.Mount(r, a)

    r.With(a.RequireUser()).Get("/private", private)
    ```

=== "Echo"

    ```go
    import echoadapter "github.com/mrmhthegreat/allauth-go/adapter/echo"

    e := echo.New()
    echoadapter.Mount(e, a)

    e.GET("/private", func(c echo.Context) error {
    	return c.String(http.StatusOK, "Hello "+a.User(c.Request()).Username)
    }, echo.WrapMiddleware(a.RequireUser()))
    ```

=== "Fiber"

    ```go
    import fiberadapter "github.com/mrmhthegreat/allauth-go/adapter/fiber"

    app := fiber.New()
    fiberadapter.Mount(app, a)

    app.Get("/private", func(c *fiber.Ctx) error {
    	u := fiberadapter.User(c, a) // nil when signed out
    	if u == nil {
    		return c.Redirect("/accounts/login?next=/private")
    	}
    	return c.SendString("Hello " + u.Username)
    })
    ```

The adapters support Gin 1, Chi 5, Echo 4 and Fiber 2.

!!! warning "Do not strip the prefix"
    The handler expects the full path, such as `/accounts/login`. Do not wrap
    it in `http.StripPrefix` or mount it inside a route group that has a
    prefix. Change `HTMLPrefix` and `APIPrefix` instead.

## Protect your own routes

| Middleware | Visitor who is signed out |
| --- | --- |
| `a.RequireUser()` | Browsers go to the login page and come back afterwards. Requests that do not accept HTML get a 401 JSON error. |
| `a.Middleware()` | The request continues, and `a.User(r)` returns `nil`. Use it for pages that only look different when signed in. |

`a.User(r)` works only on routes behind one of them. Gin has its own
versions, `ginadapter.RequireUser(a)` and `ginadapter.Middleware(a)`. Fiber
does not use `net/http`, so call `fiberadapter.User(c, a)` in the handler.

## Forms on your own pages

A sign-out button on your page posts to the built-in route and needs the CSRF
token. On a route behind either middleware:

```go
token := core.CSRFToken(core.SessionFromRequest(r))
```

```html
<form method="post" action="/accounts/logout">
  <input type="hidden" name="csrf_token" value="{{.Token}}">
  <button type="submit">Sign out</button>
</form>
```

## Route conflicts in Gin

`ginadapter.Mount` registers `/accounts/*path`. Gin does not allow other
routes under the same prefix, so pick a different `HTMLPrefix` if your app
already uses `/accounts`.
