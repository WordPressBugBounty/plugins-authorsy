/******/ (() => { // webpackBootstrap
/******/ 	"use strict";
/******/ 	// The require scope
/******/ 	const __webpack_require__ = {};
/******/ 	
/************************************************************************/
/******/ 	/* webpack/runtime/compat get default export */
/******/ 	(() => {
/******/ 		// getDefaultExport function for compatibility with non-harmony modules
/******/ 		__webpack_require__.n = (module) => {
/******/ 			const getter = module && module.__esModule ?
/******/ 				() => (module['default']) :
/******/ 				() => (module);
/******/ 			__webpack_require__.d(getter, { a: getter });
/******/ 			return getter;
/******/ 		};
/******/ 	})();
/******/ 	
/******/ 	/* webpack/runtime/define property getters */
/******/ 	(() => {
/******/ 		// define getter/value functions for harmony exports
/******/ 		__webpack_require__.d = (exports, definition) => {
/******/ 			if(Array.isArray(definition)) {
/******/ 				var i = 0;
/******/ 				while(i < definition.length) {
/******/ 					var key = definition[i++];
/******/ 					var binding = definition[i++];
/******/ 					if(!__webpack_require__.o(exports, key)) {
/******/ 						if(binding === 0) {
/******/ 							Object.defineProperty(exports, key, { enumerable: true, value: definition[i++] });
/******/ 						} else {
/******/ 							Object.defineProperty(exports, key, { enumerable: true, get: binding });
/******/ 						}
/******/ 					} else if(binding === 0) { i++; }
/******/ 				}
/******/ 			} else {
/******/ 				for(var key in definition) {
/******/ 					if(__webpack_require__.o(definition, key) && !__webpack_require__.o(exports, key)) {
/******/ 						Object.defineProperty(exports, key, { enumerable: true, get: definition[key] });
/******/ 					}
/******/ 				}
/******/ 			}
/******/ 		};
/******/ 	})();
/******/ 	
/******/ 	/* webpack/runtime/global */
/******/ 	(() => {
/******/ 		__webpack_require__.g = (function() {
/******/ 			if (typeof globalThis === 'object') return globalThis;
/******/ 			try {
/******/ 				return this || new Function('return this')();
/******/ 			} catch (e) {
/******/ 				if (typeof window === 'object') return window;
/******/ 			}
/******/ 		})();
/******/ 	})();
/******/ 	
/******/ 	/* webpack/runtime/hasOwnProperty shorthand */
/******/ 	(() => {
/******/ 		__webpack_require__.o = (obj, prop) => (Object.prototype.hasOwnProperty.call(obj, prop))
/******/ 	})();
/******/ 	
/******/ 	/* webpack/runtime/make namespace object */
/******/ 	(() => {
/******/ 		// define __esModule on exports
/******/ 		__webpack_require__.r = (exports) => {
/******/ 			if(Symbol.toStringTag) {
/******/ 				Object.defineProperty(exports, Symbol.toStringTag, { value: 'Module' });
/******/ 			}
/******/ 			Object.defineProperty(exports, '__esModule', { value: true });
/******/ 		};
/******/ 	})();
/******/ 	
/******/ 	/* webpack/runtime/set anonymous default export name */
/******/ 	(() => {
/******/ 		// set .name for anonymous default exports per ES spec
/******/ 		__webpack_require__.dn = (x) => {
/******/ 			(Object.getOwnPropertyDescriptor(x, "name") || {}).writable || Object.defineProperty(x, "name", { value: "default", configurable: true });
/******/ 		};
/******/ 	})();
/******/ 	
/******/ 	/* webpack/runtime/publicPath */
/******/ 	(() => {
/******/ 		let scriptUrl;
/******/ 		if (__webpack_require__.g.importScripts) scriptUrl = __webpack_require__.g.location + "";
/******/ 		const document = __webpack_require__.g.document;
/******/ 		if (!scriptUrl && document) {
/******/ 			if (document.currentScript?.tagName.toUpperCase() === 'SCRIPT')
/******/ 				scriptUrl = document.currentScript.src;
/******/ 			if (!scriptUrl) {
/******/ 				const scripts = document.getElementsByTagName("script");
/******/ 				if(scripts.length) {
/******/ 					let i = scripts.length - 1;
/******/ 					while (i > -1 && (!scriptUrl || !/^http(s?):/.test(scriptUrl))) scriptUrl = scripts[i--].src;
/******/ 				}
/******/ 			}
/******/ 		}
/******/ 		// When supporting browsers where an automatic publicPath is not supported you must specify an output.publicPath manually via configuration
/******/ 		// or pass an empty string ("") and set the __webpack_public_path__ variable from your code to use your own logic.
/******/ 		if (!scriptUrl) throw new Error("Automatic publicPath is not supported in this browser");
/******/ 		scriptUrl = scriptUrl.replace(/^blob:/, "").replace(/#.*$/, "").replace(/\?.*$/, "").replace(/\/[^\/]+$/, "/");
/******/ 		__webpack_require__.p = scriptUrl;
/******/ 	})();
/******/ 	
/************************************************************************/

// NAMESPACE OBJECT (decoupled): ./node_modules/axios/lib/platform/common/utils.js
var utils_namespaceObject = {};
__webpack_require__.r(utils_namespaceObject);
__webpack_require__.d(utils_namespaceObject, {
  hasBrowserEnv: () => (hasBrowserEnv),
  hasStandardBrowserEnv: () => (hasStandardBrowserEnv),
  hasStandardBrowserWebWorkerEnv: () => (hasStandardBrowserWebWorkerEnv),
  navigator: () => (_navigator),
  origin: () => (origin)
});

;// external "React"
const external_React_namespaceObject = React;
var external_React_default = /*#__PURE__*/__webpack_require__.n(external_React_namespaceObject);
;// ./node_modules/@remix-run/router/dist/router.js
/**
 * @remix-run/router v1.23.3
 *
 * Copyright (c) Remix Software Inc.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE.md file in the root directory of this source tree.
 *
 * @license MIT
 */
function _extends() {
  return _extends = Object.assign ? Object.assign.bind() : function (n) {
    for (var e = 1; e < arguments.length; e++) {
      var t = arguments[e];
      for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]);
    }
    return n;
  }, _extends.apply(null, arguments);
}

////////////////////////////////////////////////////////////////////////////////
//#region Types and Constants
////////////////////////////////////////////////////////////////////////////////
/**
 * Actions represent the type of change to a location value.
 */
var Action;
(function (Action) {
  /**
   * A POP indicates a change to an arbitrary index in the history stack, such
   * as a back or forward navigation. It does not describe the direction of the
   * navigation, only that the current index changed.
   *
   * Note: This is the default action for newly created history objects.
   */
  Action["Pop"] = "POP";
  /**
   * A PUSH indicates a new entry being added to the history stack, such as when
   * a link is clicked and a new page loads. When this happens, all subsequent
   * entries in the stack are lost.
   */
  Action["Push"] = "PUSH";
  /**
   * A REPLACE indicates the entry at the current index in the history stack
   * being replaced by a new one.
   */
  Action["Replace"] = "REPLACE";
})(Action || (Action = {}));
const PopStateEventType = "popstate";
/**
 * Memory history stores the current location in memory. It is designed for use
 * in stateful non-browser environments like tests and React Native.
 */
function createMemoryHistory(options) {
  if (options === void 0) {
    options = {};
  }
  let {
    initialEntries = ["/"],
    initialIndex,
    v5Compat = false
  } = options;
  let entries; // Declare so we can access from createMemoryLocation
  entries = initialEntries.map((entry, index) => createMemoryLocation(entry, typeof entry === "string" ? null : entry.state, index === 0 ? "default" : undefined));
  let index = clampIndex(initialIndex == null ? entries.length - 1 : initialIndex);
  let action = Action.Pop;
  let listener = null;
  function clampIndex(n) {
    return Math.min(Math.max(n, 0), entries.length - 1);
  }
  function getCurrentLocation() {
    return entries[index];
  }
  function createMemoryLocation(to, state, key) {
    if (state === void 0) {
      state = null;
    }
    let location = createLocation(entries ? getCurrentLocation().pathname : "/", to, state, key);
    warning(location.pathname.charAt(0) === "/", "relative pathnames are not supported in memory history: " + JSON.stringify(to));
    return location;
  }
  function createHref(to) {
    return typeof to === "string" ? to : createPath(to);
  }
  let history = {
    get index() {
      return index;
    },
    get action() {
      return action;
    },
    get location() {
      return getCurrentLocation();
    },
    createHref,
    createURL(to) {
      return new URL(createHref(to), "http://localhost");
    },
    encodeLocation(to) {
      let path = typeof to === "string" ? parsePath(to) : to;
      return {
        pathname: path.pathname || "",
        search: path.search || "",
        hash: path.hash || ""
      };
    },
    push(to, state) {
      action = Action.Push;
      let nextLocation = createMemoryLocation(to, state);
      index += 1;
      entries.splice(index, entries.length, nextLocation);
      if (v5Compat && listener) {
        listener({
          action,
          location: nextLocation,
          delta: 1
        });
      }
    },
    replace(to, state) {
      action = Action.Replace;
      let nextLocation = createMemoryLocation(to, state);
      entries[index] = nextLocation;
      if (v5Compat && listener) {
        listener({
          action,
          location: nextLocation,
          delta: 0
        });
      }
    },
    go(delta) {
      action = Action.Pop;
      let nextIndex = clampIndex(index + delta);
      let nextLocation = entries[nextIndex];
      index = nextIndex;
      if (listener) {
        listener({
          action,
          location: nextLocation,
          delta
        });
      }
    },
    listen(fn) {
      listener = fn;
      return () => {
        listener = null;
      };
    }
  };
  return history;
}
/**
 * Browser history stores the location in regular URLs. This is the standard for
 * most web apps, but it requires some configuration on the server to ensure you
 * serve the same app at multiple URLs.
 *
 * @see https://github.com/remix-run/history/tree/main/docs/api-reference.md#createbrowserhistory
 */
function createBrowserHistory(options) {
  if (options === void 0) {
    options = {};
  }
  function createBrowserLocation(window, globalHistory) {
    let {
      pathname,
      search,
      hash
    } = window.location;
    return createLocation("", {
      pathname,
      search,
      hash
    },
    // state defaults to `null` because `window.history.state` does
    globalHistory.state && globalHistory.state.usr || null, globalHistory.state && globalHistory.state.key || "default");
  }
  function createBrowserHref(window, to) {
    return typeof to === "string" ? to : createPath(to);
  }
  return getUrlBasedHistory(createBrowserLocation, createBrowserHref, null, options);
}
/**
 * Hash history stores the location in window.location.hash. This makes it ideal
 * for situations where you don't want to send the location to the server for
 * some reason, either because you do cannot configure it or the URL space is
 * reserved for something else.
 *
 * @see https://github.com/remix-run/history/tree/main/docs/api-reference.md#createhashhistory
 */
function createHashHistory(options) {
  if (options === void 0) {
    options = {};
  }
  function createHashLocation(window, globalHistory) {
    let {
      pathname = "/",
      search = "",
      hash = ""
    } = parsePath(window.location.hash.substr(1));
    // Hash URL should always have a leading / just like window.location.pathname
    // does, so if an app ends up at a route like /#something then we add a
    // leading slash so all of our path-matching behaves the same as if it would
    // in a browser router.  This is particularly important when there exists a
    // root splat route (<Route path="*">) since that matches internally against
    // "/*" and we'd expect /#something to 404 in a hash router app.
    if (!pathname.startsWith("/") && !pathname.startsWith(".")) {
      pathname = "/" + pathname;
    }
    return createLocation("", {
      pathname,
      search,
      hash
    },
    // state defaults to `null` because `window.history.state` does
    globalHistory.state && globalHistory.state.usr || null, globalHistory.state && globalHistory.state.key || "default");
  }
  function createHashHref(window, to) {
    let base = window.document.querySelector("base");
    let href = "";
    if (base && base.getAttribute("href")) {
      let url = window.location.href;
      let hashIndex = url.indexOf("#");
      href = hashIndex === -1 ? url : url.slice(0, hashIndex);
    }
    return href + "#" + (typeof to === "string" ? to : createPath(to));
  }
  function validateHashLocation(location, to) {
    warning(location.pathname.charAt(0) === "/", "relative pathnames are not supported in hash history.push(" + JSON.stringify(to) + ")");
  }
  return getUrlBasedHistory(createHashLocation, createHashHref, validateHashLocation, options);
}
function invariant(value, message) {
  if (value === false || value === null || typeof value === "undefined") {
    throw new Error(message);
  }
}
function warning(cond, message) {
  if (!cond) {
    // eslint-disable-next-line no-console
    if (typeof console !== "undefined") console.warn(message);
    try {
      // Welcome to debugging history!
      //
      // This error is thrown as a convenience, so you can more easily
      // find the source for a warning that appears in the console by
      // enabling "pause on exceptions" in your JavaScript debugger.
      throw new Error(message);
      // eslint-disable-next-line no-empty
    } catch (e) {}
  }
}
function createKey() {
  return Math.random().toString(36).substr(2, 8);
}
/**
 * For browser-based histories, we combine the state and key into an object
 */
function getHistoryState(location, index) {
  return {
    usr: location.state,
    key: location.key,
    idx: index
  };
}
/**
 * Creates a Location object with a unique key from the given Path
 */
function createLocation(current, to, state, key) {
  if (state === void 0) {
    state = null;
  }
  let location = _extends({
    pathname: typeof current === "string" ? current : current.pathname,
    search: "",
    hash: ""
  }, typeof to === "string" ? parsePath(to) : to, {
    state,
    // TODO: This could be cleaned up.  push/replace should probably just take
    // full Locations now and avoid the need to run through this flow at all
    // But that's a pretty big refactor to the current test suite so going to
    // keep as is for the time being and just let any incoming keys take precedence
    key: to && to.key || key || createKey()
  });
  return location;
}
/**
 * Creates a string URL path from the given pathname, search, and hash components.
 */
function createPath(_ref) {
  let {
    pathname = "/",
    search = "",
    hash = ""
  } = _ref;
  if (search && search !== "?") pathname += search.charAt(0) === "?" ? search : "?" + search;
  if (hash && hash !== "#") pathname += hash.charAt(0) === "#" ? hash : "#" + hash;
  return pathname;
}
/**
 * Parses a string URL path into its separate pathname, search, and hash components.
 */
function parsePath(path) {
  let parsedPath = {};
  if (path) {
    let hashIndex = path.indexOf("#");
    if (hashIndex >= 0) {
      parsedPath.hash = path.substr(hashIndex);
      path = path.substr(0, hashIndex);
    }
    let searchIndex = path.indexOf("?");
    if (searchIndex >= 0) {
      parsedPath.search = path.substr(searchIndex);
      path = path.substr(0, searchIndex);
    }
    if (path) {
      parsedPath.pathname = path;
    }
  }
  return parsedPath;
}
function getUrlBasedHistory(getLocation, createHref, validateLocation, options) {
  if (options === void 0) {
    options = {};
  }
  let {
    window = document.defaultView,
    v5Compat = false
  } = options;
  let globalHistory = window.history;
  let action = Action.Pop;
  let listener = null;
  let index = getIndex();
  // Index should only be null when we initialize. If not, it's because the
  // user called history.pushState or history.replaceState directly, in which
  // case we should log a warning as it will result in bugs.
  if (index == null) {
    index = 0;
    globalHistory.replaceState(_extends({}, globalHistory.state, {
      idx: index
    }), "");
  }
  function getIndex() {
    let state = globalHistory.state || {
      idx: null
    };
    return state.idx;
  }
  function handlePop() {
    action = Action.Pop;
    let nextIndex = getIndex();
    let delta = nextIndex == null ? null : nextIndex - index;
    index = nextIndex;
    if (listener) {
      listener({
        action,
        location: history.location,
        delta
      });
    }
  }
  function push(to, state) {
    action = Action.Push;
    let location = createLocation(history.location, to, state);
    if (validateLocation) validateLocation(location, to);
    index = getIndex() + 1;
    let historyState = getHistoryState(location, index);
    let url = history.createHref(location);
    // try...catch because iOS limits us to 100 pushState calls :/
    try {
      globalHistory.pushState(historyState, "", url);
    } catch (error) {
      // If the exception is because `state` can't be serialized, let that throw
      // outwards just like a replace call would so the dev knows the cause
      // https://html.spec.whatwg.org/multipage/nav-history-apis.html#shared-history-push/replace-state-steps
      // https://html.spec.whatwg.org/multipage/structured-data.html#structuredserializeinternal
      if (error instanceof DOMException && error.name === "DataCloneError") {
        throw error;
      }
      // They are going to lose state here, but there is no real
      // way to warn them about it since the page will refresh...
      window.location.assign(url);
    }
    if (v5Compat && listener) {
      listener({
        action,
        location: history.location,
        delta: 1
      });
    }
  }
  function replace(to, state) {
    action = Action.Replace;
    let location = createLocation(history.location, to, state);
    if (validateLocation) validateLocation(location, to);
    index = getIndex();
    let historyState = getHistoryState(location, index);
    let url = history.createHref(location);
    globalHistory.replaceState(historyState, "", url);
    if (v5Compat && listener) {
      listener({
        action,
        location: history.location,
        delta: 0
      });
    }
  }
  function createURL(to) {
    // window.location.origin is "null" (the literal string value) in Firefox
    // under certain conditions, notably when serving from a local HTML file
    // See https://bugzilla.mozilla.org/show_bug.cgi?id=878297
    let base = window.location.origin !== "null" ? window.location.origin : window.location.href;
    let href = typeof to === "string" ? to : createPath(to);
    // Treating this as a full URL will strip any trailing spaces so we need to
    // pre-encode them since they might be part of a matching splat param from
    // an ancestor route
    href = href.replace(/ $/, "%20");
    invariant(base, "No window.location.(origin|href) available to create URL for href: " + href);
    return new URL(href, base);
  }
  let history = {
    get action() {
      return action;
    },
    get location() {
      return getLocation(window, globalHistory);
    },
    listen(fn) {
      if (listener) {
        throw new Error("A history only accepts one active listener");
      }
      window.addEventListener(PopStateEventType, handlePop);
      listener = fn;
      return () => {
        window.removeEventListener(PopStateEventType, handlePop);
        listener = null;
      };
    },
    createHref(to) {
      return createHref(window, to);
    },
    createURL,
    encodeLocation(to) {
      // Encode a Location the same way window.location would
      let url = createURL(to);
      return {
        pathname: url.pathname,
        search: url.search,
        hash: url.hash
      };
    },
    push,
    replace,
    go(n) {
      return globalHistory.go(n);
    }
  };
  return history;
}
//#endregion

var ResultType;
(function (ResultType) {
  ResultType["data"] = "data";
  ResultType["deferred"] = "deferred";
  ResultType["redirect"] = "redirect";
  ResultType["error"] = "error";
})(ResultType || (ResultType = {}));
const immutableRouteKeys = new Set(["lazy", "caseSensitive", "path", "id", "index", "children"]);
function isIndexRoute(route) {
  return route.index === true;
}
// Walk the route tree generating unique IDs where necessary, so we are working
// solely with AgnosticDataRouteObject's within the Router
function convertRoutesToDataRoutes(routes, mapRouteProperties, parentPath, manifest) {
  if (parentPath === void 0) {
    parentPath = [];
  }
  if (manifest === void 0) {
    manifest = {};
  }
  return routes.map((route, index) => {
    let treePath = [...parentPath, String(index)];
    let id = typeof route.id === "string" ? route.id : treePath.join("-");
    invariant(route.index !== true || !route.children, "Cannot specify children on an index route");
    invariant(!manifest[id], "Found a route id collision on id \"" + id + "\".  Route " + "id's must be globally unique within Data Router usages");
    if (isIndexRoute(route)) {
      let indexRoute = _extends({}, route, mapRouteProperties(route), {
        id
      });
      manifest[id] = indexRoute;
      return indexRoute;
    } else {
      let pathOrLayoutRoute = _extends({}, route, mapRouteProperties(route), {
        id,
        children: undefined
      });
      manifest[id] = pathOrLayoutRoute;
      if (route.children) {
        pathOrLayoutRoute.children = convertRoutesToDataRoutes(route.children, mapRouteProperties, treePath, manifest);
      }
      return pathOrLayoutRoute;
    }
  });
}
/**
 * Matches the given routes to a location and returns the match data.
 *
 * @see https://reactrouter.com/v6/utils/match-routes
 */
function matchRoutes(routes, locationArg, basename) {
  if (basename === void 0) {
    basename = "/";
  }
  return matchRoutesImpl(routes, locationArg, basename, false);
}
function matchRoutesImpl(routes, locationArg, basename, allowPartial) {
  let location = typeof locationArg === "string" ? parsePath(locationArg) : locationArg;
  let pathname = stripBasename(location.pathname || "/", basename);
  if (pathname == null) {
    return null;
  }
  let branches = flattenRoutes(routes);
  rankRouteBranches(branches);
  let matches = null;
  let decoded = decodePath(pathname);
  for (let i = 0; matches == null && i < branches.length; ++i) {
    // Incoming pathnames are generally encoded from either window.location
    // or from router.navigate, but we want to match against the unencoded
    // paths in the route definitions.  Memory router locations won't be
    // encoded here but there also shouldn't be anything to decode so this
    // should be a safe operation.  This avoids needing matchRoutes to be
    // history-aware.
    matches = matchRouteBranch(branches[i], decoded, allowPartial);
  }
  return matches;
}
function convertRouteMatchToUiMatch(match, loaderData) {
  let {
    route,
    pathname,
    params
  } = match;
  return {
    id: route.id,
    pathname,
    params,
    data: loaderData[route.id],
    handle: route.handle
  };
}
function flattenRoutes(routes, branches, parentsMeta, parentPath) {
  if (branches === void 0) {
    branches = [];
  }
  if (parentsMeta === void 0) {
    parentsMeta = [];
  }
  if (parentPath === void 0) {
    parentPath = "";
  }
  let flattenRoute = (route, index, relativePath) => {
    let meta = {
      relativePath: relativePath === undefined ? route.path || "" : relativePath,
      caseSensitive: route.caseSensitive === true,
      childrenIndex: index,
      route
    };
    if (meta.relativePath.startsWith("/")) {
      invariant(meta.relativePath.startsWith(parentPath), "Absolute route path \"" + meta.relativePath + "\" nested under path " + ("\"" + parentPath + "\" is not valid. An absolute child route path ") + "must start with the combined path of all its parent routes.");
      meta.relativePath = meta.relativePath.slice(parentPath.length);
    }
    let path = joinPaths([parentPath, meta.relativePath]);
    let routesMeta = parentsMeta.concat(meta);
    // Add the children before adding this route to the array, so we traverse the
    // route tree depth-first and child routes appear before their parents in
    // the "flattened" version.
    if (route.children && route.children.length > 0) {
      invariant(
      // Our types know better, but runtime JS may not!
      // @ts-expect-error
      route.index !== true, "Index routes must not have child routes. Please remove " + ("all child routes from route path \"" + path + "\"."));
      flattenRoutes(route.children, branches, routesMeta, path);
    }
    // Routes without a path shouldn't ever match by themselves unless they are
    // index routes, so don't add them to the list of possible branches.
    if (route.path == null && !route.index) {
      return;
    }
    branches.push({
      path,
      score: computeScore(path, route.index),
      routesMeta
    });
  };
  routes.forEach((route, index) => {
    var _route$path;
    // coarse-grain check for optional params
    if (route.path === "" || !((_route$path = route.path) != null && _route$path.includes("?"))) {
      flattenRoute(route, index);
    } else {
      for (let exploded of explodeOptionalSegments(route.path)) {
        flattenRoute(route, index, exploded);
      }
    }
  });
  return branches;
}
/**
 * Computes all combinations of optional path segments for a given path,
 * excluding combinations that are ambiguous and of lower priority.
 *
 * For example, `/one/:two?/three/:four?/:five?` explodes to:
 * - `/one/three`
 * - `/one/:two/three`
 * - `/one/three/:four`
 * - `/one/three/:five`
 * - `/one/:two/three/:four`
 * - `/one/:two/three/:five`
 * - `/one/three/:four/:five`
 * - `/one/:two/three/:four/:five`
 */
function explodeOptionalSegments(path) {
  let segments = path.split("/");
  if (segments.length === 0) return [];
  let [first, ...rest] = segments;
  // Optional path segments are denoted by a trailing `?`
  let isOptional = first.endsWith("?");
  // Compute the corresponding required segment: `foo?` -> `foo`
  let required = first.replace(/\?$/, "");
  if (rest.length === 0) {
    // Intepret empty string as omitting an optional segment
    // `["one", "", "three"]` corresponds to omitting `:two` from `/one/:two?/three` -> `/one/three`
    return isOptional ? [required, ""] : [required];
  }
  let restExploded = explodeOptionalSegments(rest.join("/"));
  let result = [];
  // All child paths with the prefix.  Do this for all children before the
  // optional version for all children, so we get consistent ordering where the
  // parent optional aspect is preferred as required.  Otherwise, we can get
  // child sections interspersed where deeper optional segments are higher than
  // parent optional segments, where for example, /:two would explode _earlier_
  // then /:one.  By always including the parent as required _for all children_
  // first, we avoid this issue
  result.push(...restExploded.map(subpath => subpath === "" ? required : [required, subpath].join("/")));
  // Then, if this is an optional value, add all child versions without
  if (isOptional) {
    result.push(...restExploded);
  }
  // for absolute paths, ensure `/` instead of empty segment
  return result.map(exploded => path.startsWith("/") && exploded === "" ? "/" : exploded);
}
function rankRouteBranches(branches) {
  branches.sort((a, b) => a.score !== b.score ? b.score - a.score // Higher score first
  : compareIndexes(a.routesMeta.map(meta => meta.childrenIndex), b.routesMeta.map(meta => meta.childrenIndex)));
}
const paramRe = /^:[\w-]+$/;
const dynamicSegmentValue = 3;
const indexRouteValue = 2;
const emptySegmentValue = 1;
const staticSegmentValue = 10;
const splatPenalty = -2;
const isSplat = s => s === "*";
function computeScore(path, index) {
  let segments = path.split("/");
  let initialScore = segments.length;
  if (segments.some(isSplat)) {
    initialScore += splatPenalty;
  }
  if (index) {
    initialScore += indexRouteValue;
  }
  return segments.filter(s => !isSplat(s)).reduce((score, segment) => score + (paramRe.test(segment) ? dynamicSegmentValue : segment === "" ? emptySegmentValue : staticSegmentValue), initialScore);
}
function compareIndexes(a, b) {
  let siblings = a.length === b.length && a.slice(0, -1).every((n, i) => n === b[i]);
  return siblings ?
  // If two routes are siblings, we should try to match the earlier sibling
  // first. This allows people to have fine-grained control over the matching
  // behavior by simply putting routes with identical paths in the order they
  // want them tried.
  a[a.length - 1] - b[b.length - 1] :
  // Otherwise, it doesn't really make sense to rank non-siblings by index,
  // so they sort equally.
  0;
}
function matchRouteBranch(branch, pathname, allowPartial) {
  if (allowPartial === void 0) {
    allowPartial = false;
  }
  let {
    routesMeta
  } = branch;
  let matchedParams = {};
  let matchedPathname = "/";
  let matches = [];
  for (let i = 0; i < routesMeta.length; ++i) {
    let meta = routesMeta[i];
    let end = i === routesMeta.length - 1;
    let remainingPathname = matchedPathname === "/" ? pathname : pathname.slice(matchedPathname.length) || "/";
    let match = matchPath({
      path: meta.relativePath,
      caseSensitive: meta.caseSensitive,
      end
    }, remainingPathname);
    let route = meta.route;
    if (!match && end && allowPartial && !routesMeta[routesMeta.length - 1].route.index) {
      match = matchPath({
        path: meta.relativePath,
        caseSensitive: meta.caseSensitive,
        end: false
      }, remainingPathname);
    }
    if (!match) {
      return null;
    }
    Object.assign(matchedParams, match.params);
    matches.push({
      // TODO: Can this as be avoided?
      params: matchedParams,
      pathname: joinPaths([matchedPathname, match.pathname]),
      pathnameBase: normalizePathname(joinPaths([matchedPathname, match.pathnameBase])),
      route
    });
    if (match.pathnameBase !== "/") {
      matchedPathname = joinPaths([matchedPathname, match.pathnameBase]);
    }
  }
  return matches;
}
/**
 * Returns a path with params interpolated.
 *
 * @see https://reactrouter.com/v6/utils/generate-path
 */
function generatePath(originalPath, params) {
  if (params === void 0) {
    params = {};
  }
  let path = originalPath;
  if (path.endsWith("*") && path !== "*" && !path.endsWith("/*")) {
    warning(false, "Route path \"" + path + "\" will be treated as if it were " + ("\"" + path.replace(/\*$/, "/*") + "\" because the `*` character must ") + "always follow a `/` in the pattern. To get rid of this warning, " + ("please change the route path to \"" + path.replace(/\*$/, "/*") + "\"."));
    path = path.replace(/\*$/, "/*");
  }
  // ensure `/` is added at the beginning if the path is absolute
  const prefix = path.startsWith("/") ? "/" : "";
  const stringify = p => p == null ? "" : typeof p === "string" ? p : String(p);
  const segments = path.split(/\/+/).map((segment, index, array) => {
    const isLastSegment = index === array.length - 1;
    // only apply the splat if it's the last segment
    if (isLastSegment && segment === "*") {
      const star = "*";
      // Apply the splat
      return stringify(params[star]);
    }
    const keyMatch = segment.match(/^:([\w-]+)(\??)$/);
    if (keyMatch) {
      const [, key, optional] = keyMatch;
      let param = params[key];
      invariant(optional === "?" || param != null, "Missing \":" + key + "\" param");
      return stringify(param);
    }
    // Remove any optional markers from optional static segments
    return segment.replace(/\?$/g, "");
  })
  // Remove empty segments
  .filter(segment => !!segment);
  return prefix + segments.join("/");
}
/**
 * Performs pattern matching on a URL pathname and returns information about
 * the match.
 *
 * @see https://reactrouter.com/v6/utils/match-path
 */
function matchPath(pattern, pathname) {
  if (typeof pattern === "string") {
    pattern = {
      path: pattern,
      caseSensitive: false,
      end: true
    };
  }
  let [matcher, compiledParams] = compilePath(pattern.path, pattern.caseSensitive, pattern.end);
  let match = pathname.match(matcher);
  if (!match) return null;
  let matchedPathname = match[0];
  let pathnameBase = matchedPathname.replace(/(.)\/+$/, "$1");
  let captureGroups = match.slice(1);
  let params = compiledParams.reduce((memo, _ref, index) => {
    let {
      paramName,
      isOptional
    } = _ref;
    // We need to compute the pathnameBase here using the raw splat value
    // instead of using params["*"] later because it will be decoded then
    if (paramName === "*") {
      let splatValue = captureGroups[index] || "";
      pathnameBase = matchedPathname.slice(0, matchedPathname.length - splatValue.length).replace(/(.)\/+$/, "$1");
    }
    const value = captureGroups[index];
    if (isOptional && !value) {
      memo[paramName] = undefined;
    } else {
      memo[paramName] = (value || "").replace(/%2F/g, "/");
    }
    return memo;
  }, {});
  return {
    params,
    pathname: matchedPathname,
    pathnameBase,
    pattern
  };
}
function compilePath(path, caseSensitive, end) {
  if (caseSensitive === void 0) {
    caseSensitive = false;
  }
  if (end === void 0) {
    end = true;
  }
  warning(path === "*" || !path.endsWith("*") || path.endsWith("/*"), "Route path \"" + path + "\" will be treated as if it were " + ("\"" + path.replace(/\*$/, "/*") + "\" because the `*` character must ") + "always follow a `/` in the pattern. To get rid of this warning, " + ("please change the route path to \"" + path.replace(/\*$/, "/*") + "\"."));
  let params = [];
  let regexpSource = "^" + path.replace(/\/*\*?$/, "") // Ignore trailing / and /*, we'll handle it below
  .replace(/^\/*/, "/") // Make sure it has a leading /
  .replace(/[\\.*+^${}|()[\]]/g, "\\$&") // Escape special regex chars
  .replace(/\/:([\w-]+)(\?)?/g, (_, paramName, isOptional) => {
    params.push({
      paramName,
      isOptional: isOptional != null
    });
    return isOptional ? "/?([^\\/]+)?" : "/([^\\/]+)";
  });
  if (path.endsWith("*")) {
    params.push({
      paramName: "*"
    });
    regexpSource += path === "*" || path === "/*" ? "(.*)$" // Already matched the initial /, just match the rest
    : "(?:\\/(.+)|\\/*)$"; // Don't include the / in params["*"]
  } else if (end) {
    // When matching to the end, ignore trailing slashes
    regexpSource += "\\/*$";
  } else if (path !== "" && path !== "/") {
    // If our path is non-empty and contains anything beyond an initial slash,
    // then we have _some_ form of path in our regex, so we should expect to
    // match only if we find the end of this path segment.  Look for an optional
    // non-captured trailing slash (to match a portion of the URL) or the end
    // of the path (if we've matched to the end).  We used to do this with a
    // word boundary but that gives false positives on routes like
    // /user-preferences since `-` counts as a word boundary.
    regexpSource += "(?:(?=\\/|$))";
  } else ;
  let matcher = new RegExp(regexpSource, caseSensitive ? undefined : "i");
  return [matcher, params];
}
function decodePath(value) {
  try {
    return value.split("/").map(v => decodeURIComponent(v).replace(/\//g, "%2F")).join("/");
  } catch (error) {
    warning(false, "The URL path \"" + value + "\" could not be decoded because it is is a " + "malformed URL segment. This is probably due to a bad percent " + ("encoding (" + error + ")."));
    return value;
  }
}
/**
 * @private
 */
function stripBasename(pathname, basename) {
  if (basename === "/") return pathname;
  if (!pathname.toLowerCase().startsWith(basename.toLowerCase())) {
    return null;
  }
  // We want to leave trailing slash behavior in the user's control, so if they
  // specify a basename with a trailing slash, we should support it
  let startIndex = basename.endsWith("/") ? basename.length - 1 : basename.length;
  let nextChar = pathname.charAt(startIndex);
  if (nextChar && nextChar !== "/") {
    // pathname does not start with basename/
    return null;
  }
  return pathname.slice(startIndex) || "/";
}
const ABSOLUTE_URL_REGEX$1 = /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i;
const isAbsoluteUrl = url => ABSOLUTE_URL_REGEX$1.test(url);
/**
 * Returns a resolved path object relative to the given pathname.
 *
 * @see https://reactrouter.com/v6/utils/resolve-path
 */
function resolvePath(to, fromPathname) {
  if (fromPathname === void 0) {
    fromPathname = "/";
  }
  let {
    pathname: toPathname,
    search = "",
    hash = ""
  } = typeof to === "string" ? parsePath(to) : to;
  let pathname;
  if (toPathname) {
    if (isAbsoluteUrl(toPathname)) {
      pathname = toPathname;
    } else {
      if (toPathname.includes("//")) {
        let oldPathname = toPathname;
        toPathname = removeDoubleSlashes(toPathname);
        warning(false, "Pathnames cannot have embedded double slashes - normalizing " + (oldPathname + " -> " + toPathname));
      }
      if (toPathname.startsWith("/")) {
        pathname = resolvePathname(toPathname.substring(1), "/");
      } else {
        pathname = resolvePathname(toPathname, fromPathname);
      }
    }
  } else {
    pathname = fromPathname;
  }
  return {
    pathname,
    search: normalizeSearch(search),
    hash: normalizeHash(hash)
  };
}
function resolvePathname(relativePath, fromPathname) {
  let segments = fromPathname.replace(/\/+$/, "").split("/");
  let relativeSegments = relativePath.split("/");
  relativeSegments.forEach(segment => {
    if (segment === "..") {
      // Keep the root "" segment so the pathname starts at /
      if (segments.length > 1) segments.pop();
    } else if (segment !== ".") {
      segments.push(segment);
    }
  });
  return segments.length > 1 ? segments.join("/") : "/";
}
function getInvalidPathError(char, field, dest, path) {
  return "Cannot include a '" + char + "' character in a manually specified " + ("`to." + field + "` field [" + JSON.stringify(path) + "].  Please separate it out to the ") + ("`to." + dest + "` field. Alternatively you may provide the full path as ") + "a string in <Link to=\"...\"> and the router will parse it for you.";
}
/**
 * @private
 *
 * When processing relative navigation we want to ignore ancestor routes that
 * do not contribute to the path, such that index/pathless layout routes don't
 * interfere.
 *
 * For example, when moving a route element into an index route and/or a
 * pathless layout route, relative link behavior contained within should stay
 * the same.  Both of the following examples should link back to the root:
 *
 *   <Route path="/">
 *     <Route path="accounts" element={<Link to=".."}>
 *   </Route>
 *
 *   <Route path="/">
 *     <Route path="accounts">
 *       <Route element={<AccountsLayout />}>       // <-- Does not contribute
 *         <Route index element={<Link to=".."} />  // <-- Does not contribute
 *       </Route
 *     </Route>
 *   </Route>
 */
function getPathContributingMatches(matches) {
  return matches.filter((match, index) => index === 0 || match.route.path && match.route.path.length > 0);
}
// Return the array of pathnames for the current route matches - used to
// generate the routePathnames input for resolveTo()
function getResolveToMatches(matches, v7_relativeSplatPath) {
  let pathMatches = getPathContributingMatches(matches);
  // When v7_relativeSplatPath is enabled, use the full pathname for the leaf
  // match so we include splat values for "." links.  See:
  // https://github.com/remix-run/react-router/issues/11052#issuecomment-1836589329
  if (v7_relativeSplatPath) {
    return pathMatches.map((match, idx) => idx === pathMatches.length - 1 ? match.pathname : match.pathnameBase);
  }
  return pathMatches.map(match => match.pathnameBase);
}
/**
 * @private
 */
function resolveTo(toArg, routePathnames, locationPathname, isPathRelative) {
  if (isPathRelative === void 0) {
    isPathRelative = false;
  }
  let to;
  if (typeof toArg === "string") {
    to = parsePath(toArg);
  } else {
    to = _extends({}, toArg);
    invariant(!to.pathname || !to.pathname.includes("?"), getInvalidPathError("?", "pathname", "search", to));
    invariant(!to.pathname || !to.pathname.includes("#"), getInvalidPathError("#", "pathname", "hash", to));
    invariant(!to.search || !to.search.includes("#"), getInvalidPathError("#", "search", "hash", to));
  }
  let isEmptyPath = toArg === "" || to.pathname === "";
  let toPathname = isEmptyPath ? "/" : to.pathname;
  let from;
  // Routing is relative to the current pathname if explicitly requested.
  //
  // If a pathname is explicitly provided in `to`, it should be relative to the
  // route context. This is explained in `Note on `<Link to>` values` in our
  // migration guide from v5 as a means of disambiguation between `to` values
  // that begin with `/` and those that do not. However, this is problematic for
  // `to` values that do not provide a pathname. `to` can simply be a search or
  // hash string, in which case we should assume that the navigation is relative
  // to the current location's pathname and *not* the route pathname.
  if (toPathname == null) {
    from = locationPathname;
  } else {
    let routePathnameIndex = routePathnames.length - 1;
    // With relative="route" (the default), each leading .. segment means
    // "go up one route" instead of "go up one URL segment".  This is a key
    // difference from how <a href> works and a major reason we call this a
    // "to" value instead of a "href".
    if (!isPathRelative && toPathname.startsWith("..")) {
      let toSegments = toPathname.split("/");
      while (toSegments[0] === "..") {
        toSegments.shift();
        routePathnameIndex -= 1;
      }
      to.pathname = toSegments.join("/");
    }
    from = routePathnameIndex >= 0 ? routePathnames[routePathnameIndex] : "/";
  }
  let path = resolvePath(to, from);
  // Ensure the pathname has a trailing slash if the original "to" had one
  let hasExplicitTrailingSlash = toPathname && toPathname !== "/" && toPathname.endsWith("/");
  // Or if this was a link to the current path which has a trailing slash
  let hasCurrentTrailingSlash = (isEmptyPath || toPathname === ".") && locationPathname.endsWith("/");
  if (!path.pathname.endsWith("/") && (hasExplicitTrailingSlash || hasCurrentTrailingSlash)) {
    path.pathname += "/";
  }
  return path;
}
/**
 * @private
 */
function getToPathname(to) {
  // Empty strings should be treated the same as / paths
  return to === "" || to.pathname === "" ? "/" : typeof to === "string" ? parsePath(to).pathname : to.pathname;
}
const removeDoubleSlashes = path => path.replace(/\/\/+/g, "/");
/**
 * @private
 */
const joinPaths = paths => removeDoubleSlashes(paths.join("/"));
/**
 * @private
 */
const normalizePathname = pathname => pathname.replace(/\/+$/, "").replace(/^\/*/, "/");
/**
 * @private
 */
const normalizeSearch = search => !search || search === "?" ? "" : search.startsWith("?") ? search : "?" + search;
/**
 * @private
 */
const normalizeHash = hash => !hash || hash === "#" ? "" : hash.startsWith("#") ? hash : "#" + hash;
/**
 * This is a shortcut for creating `application/json` responses. Converts `data`
 * to JSON and sets the `Content-Type` header.
 *
 * @deprecated The `json` method is deprecated in favor of returning raw objects.
 * This method will be removed in v7.
 */
const json = function json(data, init) {
  if (init === void 0) {
    init = {};
  }
  let responseInit = typeof init === "number" ? {
    status: init
  } : init;
  let headers = new Headers(responseInit.headers);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json; charset=utf-8");
  }
  return new Response(JSON.stringify(data), _extends({}, responseInit, {
    headers
  }));
};
class DataWithResponseInit {
  constructor(data, init) {
    this.type = "DataWithResponseInit";
    this.data = data;
    this.init = init || null;
  }
}
/**
 * Create "responses" that contain `status`/`headers` without forcing
 * serialization into an actual `Response` - used by Remix single fetch
 */
function data(data, init) {
  return new DataWithResponseInit(data, typeof init === "number" ? {
    status: init
  } : init);
}
class AbortedDeferredError extends Error {}
class DeferredData {
  constructor(data, responseInit) {
    this.pendingKeysSet = new Set();
    this.subscribers = new Set();
    this.deferredKeys = [];
    invariant(data && typeof data === "object" && !Array.isArray(data), "defer() only accepts plain objects");
    // Set up an AbortController + Promise we can race against to exit early
    // cancellation
    let reject;
    this.abortPromise = new Promise((_, r) => reject = r);
    this.controller = new AbortController();
    let onAbort = () => reject(new AbortedDeferredError("Deferred data aborted"));
    this.unlistenAbortSignal = () => this.controller.signal.removeEventListener("abort", onAbort);
    this.controller.signal.addEventListener("abort", onAbort);
    this.data = Object.entries(data).reduce((acc, _ref2) => {
      let [key, value] = _ref2;
      return Object.assign(acc, {
        [key]: this.trackPromise(key, value)
      });
    }, {});
    if (this.done) {
      // All incoming values were resolved
      this.unlistenAbortSignal();
    }
    this.init = responseInit;
  }
  trackPromise(key, value) {
    if (!(value instanceof Promise)) {
      return value;
    }
    this.deferredKeys.push(key);
    this.pendingKeysSet.add(key);
    // We store a little wrapper promise that will be extended with
    // _data/_error props upon resolve/reject
    let promise = Promise.race([value, this.abortPromise]).then(data => this.onSettle(promise, key, undefined, data), error => this.onSettle(promise, key, error));
    // Register rejection listeners to avoid uncaught promise rejections on
    // errors or aborted deferred values
    promise.catch(() => {});
    Object.defineProperty(promise, "_tracked", {
      get: () => true
    });
    return promise;
  }
  onSettle(promise, key, error, data) {
    if (this.controller.signal.aborted && error instanceof AbortedDeferredError) {
      this.unlistenAbortSignal();
      Object.defineProperty(promise, "_error", {
        get: () => error
      });
      return Promise.reject(error);
    }
    this.pendingKeysSet.delete(key);
    if (this.done) {
      // Nothing left to abort!
      this.unlistenAbortSignal();
    }
    // If the promise was resolved/rejected with undefined, we'll throw an error as you
    // should always resolve with a value or null
    if (error === undefined && data === undefined) {
      let undefinedError = new Error("Deferred data for key \"" + key + "\" resolved/rejected with `undefined`, " + "you must resolve/reject with a value or `null`.");
      Object.defineProperty(promise, "_error", {
        get: () => undefinedError
      });
      this.emit(false, key);
      return Promise.reject(undefinedError);
    }
    if (data === undefined) {
      Object.defineProperty(promise, "_error", {
        get: () => error
      });
      this.emit(false, key);
      return Promise.reject(error);
    }
    Object.defineProperty(promise, "_data", {
      get: () => data
    });
    this.emit(false, key);
    return data;
  }
  emit(aborted, settledKey) {
    this.subscribers.forEach(subscriber => subscriber(aborted, settledKey));
  }
  subscribe(fn) {
    this.subscribers.add(fn);
    return () => this.subscribers.delete(fn);
  }
  cancel() {
    this.controller.abort();
    this.pendingKeysSet.forEach((v, k) => this.pendingKeysSet.delete(k));
    this.emit(true);
  }
  async resolveData(signal) {
    let aborted = false;
    if (!this.done) {
      let onAbort = () => this.cancel();
      signal.addEventListener("abort", onAbort);
      aborted = await new Promise(resolve => {
        this.subscribe(aborted => {
          signal.removeEventListener("abort", onAbort);
          if (aborted || this.done) {
            resolve(aborted);
          }
        });
      });
    }
    return aborted;
  }
  get done() {
    return this.pendingKeysSet.size === 0;
  }
  get unwrappedData() {
    invariant(this.data !== null && this.done, "Can only unwrap data on initialized and settled deferreds");
    return Object.entries(this.data).reduce((acc, _ref3) => {
      let [key, value] = _ref3;
      return Object.assign(acc, {
        [key]: unwrapTrackedPromise(value)
      });
    }, {});
  }
  get pendingKeys() {
    return Array.from(this.pendingKeysSet);
  }
}
function isTrackedPromise(value) {
  return value instanceof Promise && value._tracked === true;
}
function unwrapTrackedPromise(value) {
  if (!isTrackedPromise(value)) {
    return value;
  }
  if (value._error) {
    throw value._error;
  }
  return value._data;
}
/**
 * @deprecated The `defer` method is deprecated in favor of returning raw
 * objects. This method will be removed in v7.
 */
const defer = function defer(data, init) {
  if (init === void 0) {
    init = {};
  }
  let responseInit = typeof init === "number" ? {
    status: init
  } : init;
  return new DeferredData(data, responseInit);
};
/**
 * A redirect response. Sets the status code and the `Location` header.
 * Defaults to "302 Found".
 */
const redirect = function redirect(url, init) {
  if (init === void 0) {
    init = 302;
  }
  let responseInit = init;
  if (typeof responseInit === "number") {
    responseInit = {
      status: responseInit
    };
  } else if (typeof responseInit.status === "undefined") {
    responseInit.status = 302;
  }
  let headers = new Headers(responseInit.headers);
  headers.set("Location", url);
  return new Response(null, _extends({}, responseInit, {
    headers
  }));
};
/**
 * A redirect response that will force a document reload to the new location.
 * Sets the status code and the `Location` header.
 * Defaults to "302 Found".
 */
const redirectDocument = (url, init) => {
  let response = redirect(url, init);
  response.headers.set("X-Remix-Reload-Document", "true");
  return response;
};
/**
 * A redirect response that will perform a `history.replaceState` instead of a
 * `history.pushState` for client-side navigation redirects.
 * Sets the status code and the `Location` header.
 * Defaults to "302 Found".
 */
const replace = (url, init) => {
  let response = redirect(url, init);
  response.headers.set("X-Remix-Replace", "true");
  return response;
};
/**
 * @private
 * Utility class we use to hold auto-unwrapped 4xx/5xx Response bodies
 *
 * We don't export the class for public use since it's an implementation
 * detail, but we export the interface above so folks can build their own
 * abstractions around instances via isRouteErrorResponse()
 */
class ErrorResponseImpl {
  constructor(status, statusText, data, internal) {
    if (internal === void 0) {
      internal = false;
    }
    this.status = status;
    this.statusText = statusText || "";
    this.internal = internal;
    if (data instanceof Error) {
      this.data = data.toString();
      this.error = data;
    } else {
      this.data = data;
    }
  }
}
/**
 * Check if the given error is an ErrorResponse generated from a 4xx/5xx
 * Response thrown from an action/loader
 */
function isRouteErrorResponse(error) {
  return error != null && typeof error.status === "number" && typeof error.statusText === "string" && typeof error.internal === "boolean" && "data" in error;
}

const validMutationMethodsArr = ["post", "put", "patch", "delete"];
const validMutationMethods = new Set(validMutationMethodsArr);
const validRequestMethodsArr = ["get", ...validMutationMethodsArr];
const validRequestMethods = new Set(validRequestMethodsArr);
const redirectStatusCodes = new Set([301, 302, 303, 307, 308]);
const redirectPreserveMethodStatusCodes = new Set([307, 308]);
const IDLE_NAVIGATION = {
  state: "idle",
  location: undefined,
  formMethod: undefined,
  formAction: undefined,
  formEncType: undefined,
  formData: undefined,
  json: undefined,
  text: undefined
};
const IDLE_FETCHER = {
  state: "idle",
  data: undefined,
  formMethod: undefined,
  formAction: undefined,
  formEncType: undefined,
  formData: undefined,
  json: undefined,
  text: undefined
};
const IDLE_BLOCKER = {
  state: "unblocked",
  proceed: undefined,
  reset: undefined,
  location: undefined
};
const ABSOLUTE_URL_REGEX = /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i;
const defaultMapRouteProperties = route => ({
  hasErrorBoundary: Boolean(route.hasErrorBoundary)
});
const TRANSITIONS_STORAGE_KEY = "remix-router-transitions";
//#endregion
////////////////////////////////////////////////////////////////////////////////
//#region createRouter
////////////////////////////////////////////////////////////////////////////////
/**
 * Create a router and listen to history POP navigations
 */
function createRouter(init) {
  const routerWindow = init.window ? init.window : typeof window !== "undefined" ? window : undefined;
  const isBrowser = typeof routerWindow !== "undefined" && typeof routerWindow.document !== "undefined" && typeof routerWindow.document.createElement !== "undefined";
  const isServer = !isBrowser;
  invariant(init.routes.length > 0, "You must provide a non-empty routes array to createRouter");
  let mapRouteProperties;
  if (init.mapRouteProperties) {
    mapRouteProperties = init.mapRouteProperties;
  } else if (init.detectErrorBoundary) {
    // If they are still using the deprecated version, wrap it with the new API
    let detectErrorBoundary = init.detectErrorBoundary;
    mapRouteProperties = route => ({
      hasErrorBoundary: detectErrorBoundary(route)
    });
  } else {
    mapRouteProperties = defaultMapRouteProperties;
  }
  // Routes keyed by ID
  let manifest = {};
  // Routes in tree format for matching
  let dataRoutes = convertRoutesToDataRoutes(init.routes, mapRouteProperties, undefined, manifest);
  let inFlightDataRoutes;
  let basename = init.basename || "/";
  let dataStrategyImpl = init.dataStrategy || defaultDataStrategy;
  let patchRoutesOnNavigationImpl = init.patchRoutesOnNavigation;
  // Config driven behavior flags
  let future = _extends({
    v7_fetcherPersist: false,
    v7_normalizeFormMethod: false,
    v7_partialHydration: false,
    v7_prependBasename: false,
    v7_relativeSplatPath: false,
    v7_skipActionErrorRevalidation: false
  }, init.future);
  // Cleanup function for history
  let unlistenHistory = null;
  // Externally-provided functions to call on all state changes
  let subscribers = new Set();
  // Externally-provided object to hold scroll restoration locations during routing
  let savedScrollPositions = null;
  // Externally-provided function to get scroll restoration keys
  let getScrollRestorationKey = null;
  // Externally-provided function to get current scroll position
  let getScrollPosition = null;
  // One-time flag to control the initial hydration scroll restoration.  Because
  // we don't get the saved positions from <ScrollRestoration /> until _after_
  // the initial render, we need to manually trigger a separate updateState to
  // send along the restoreScrollPosition
  // Set to true if we have `hydrationData` since we assume we were SSR'd and that
  // SSR did the initial scroll restoration.
  let initialScrollRestored = init.hydrationData != null;
  let initialMatches = matchRoutes(dataRoutes, init.history.location, basename);
  let initialMatchesIsFOW = false;
  let initialErrors = null;
  if (initialMatches == null && !patchRoutesOnNavigationImpl) {
    // If we do not match a user-provided-route, fall back to the root
    // to allow the error boundary to take over
    let error = getInternalRouterError(404, {
      pathname: init.history.location.pathname
    });
    let {
      matches,
      route
    } = getShortCircuitMatches(dataRoutes);
    initialMatches = matches;
    initialErrors = {
      [route.id]: error
    };
  }
  // In SPA apps, if the user provided a patchRoutesOnNavigation implementation and
  // our initial match is a splat route, clear them out so we run through lazy
  // discovery on hydration in case there's a more accurate lazy route match.
  // In SSR apps (with `hydrationData`), we expect that the server will send
  // up the proper matched routes so we don't want to run lazy discovery on
  // initial hydration and want to hydrate into the splat route.
  if (initialMatches && !init.hydrationData) {
    let fogOfWar = checkFogOfWar(initialMatches, dataRoutes, init.history.location.pathname);
    if (fogOfWar.active) {
      initialMatches = null;
    }
  }
  let initialized;
  if (!initialMatches) {
    initialized = false;
    initialMatches = [];
    // If partial hydration and fog of war is enabled, we will be running
    // `patchRoutesOnNavigation` during hydration so include any partial matches as
    // the initial matches so we can properly render `HydrateFallback`'s
    if (future.v7_partialHydration) {
      let fogOfWar = checkFogOfWar(null, dataRoutes, init.history.location.pathname);
      if (fogOfWar.active && fogOfWar.matches) {
        initialMatchesIsFOW = true;
        initialMatches = fogOfWar.matches;
      }
    }
  } else if (initialMatches.some(m => m.route.lazy)) {
    // All initialMatches need to be loaded before we're ready.  If we have lazy
    // functions around still then we'll need to run them in initialize()
    initialized = false;
  } else if (!initialMatches.some(m => m.route.loader)) {
    // If we've got no loaders to run, then we're good to go
    initialized = true;
  } else if (future.v7_partialHydration) {
    // If partial hydration is enabled, we're initialized so long as we were
    // provided with hydrationData for every route with a loader, and no loaders
    // were marked for explicit hydration
    let loaderData = init.hydrationData ? init.hydrationData.loaderData : null;
    let errors = init.hydrationData ? init.hydrationData.errors : null;
    // If errors exist, don't consider routes below the boundary
    if (errors) {
      let idx = initialMatches.findIndex(m => errors[m.route.id] !== undefined);
      initialized = initialMatches.slice(0, idx + 1).every(m => !shouldLoadRouteOnHydration(m.route, loaderData, errors));
    } else {
      initialized = initialMatches.every(m => !shouldLoadRouteOnHydration(m.route, loaderData, errors));
    }
  } else {
    // Without partial hydration - we're initialized if we were provided any
    // hydrationData - which is expected to be complete
    initialized = init.hydrationData != null;
  }
  let router;
  let state = {
    historyAction: init.history.action,
    location: init.history.location,
    matches: initialMatches,
    initialized,
    navigation: IDLE_NAVIGATION,
    // Don't restore on initial updateState() if we were SSR'd
    restoreScrollPosition: init.hydrationData != null ? false : null,
    preventScrollReset: false,
    revalidation: "idle",
    loaderData: init.hydrationData && init.hydrationData.loaderData || {},
    actionData: init.hydrationData && init.hydrationData.actionData || null,
    errors: init.hydrationData && init.hydrationData.errors || initialErrors,
    fetchers: new Map(),
    blockers: new Map()
  };
  // -- Stateful internal variables to manage navigations --
  // Current navigation in progress (to be committed in completeNavigation)
  let pendingAction = Action.Pop;
  // Should the current navigation prevent the scroll reset if scroll cannot
  // be restored?
  let pendingPreventScrollReset = false;
  // AbortController for the active navigation
  let pendingNavigationController;
  // Should the current navigation enable document.startViewTransition?
  let pendingViewTransitionEnabled = false;
  // Store applied view transitions so we can apply them on POP
  let appliedViewTransitions = new Map();
  // Cleanup function for persisting applied transitions to sessionStorage
  let removePageHideEventListener = null;
  // We use this to avoid touching history in completeNavigation if a
  // revalidation is entirely uninterrupted
  let isUninterruptedRevalidation = false;
  // Use this internal flag to force revalidation of all loaders:
  //  - submissions (completed or interrupted)
  //  - useRevalidator()
  //  - X-Remix-Revalidate (from redirect)
  let isRevalidationRequired = false;
  // Use this internal array to capture routes that require revalidation due
  // to a cancelled deferred on action submission
  let cancelledDeferredRoutes = [];
  // Use this internal array to capture fetcher loads that were cancelled by an
  // action navigation and require revalidation
  let cancelledFetcherLoads = new Set();
  // AbortControllers for any in-flight fetchers
  let fetchControllers = new Map();
  // Track loads based on the order in which they started
  let incrementingLoadId = 0;
  // Track the outstanding pending navigation data load to be compared against
  // the globally incrementing load when a fetcher load lands after a completed
  // navigation
  let pendingNavigationLoadId = -1;
  // Fetchers that triggered data reloads as a result of their actions
  let fetchReloadIds = new Map();
  // Fetchers that triggered redirect navigations
  let fetchRedirectIds = new Set();
  // Most recent href/match for fetcher.load calls for fetchers
  let fetchLoadMatches = new Map();
  // Ref-count mounted fetchers so we know when it's ok to clean them up
  let activeFetchers = new Map();
  // Fetchers that have requested a delete when using v7_fetcherPersist,
  // they'll be officially removed after they return to idle
  let deletedFetchers = new Set();
  // Store DeferredData instances for active route matches.  When a
  // route loader returns defer() we stick one in here.  Then, when a nested
  // promise resolves we update loaderData.  If a new navigation starts we
  // cancel active deferreds for eliminated routes.
  let activeDeferreds = new Map();
  // Store blocker functions in a separate Map outside of router state since
  // we don't need to update UI state if they change
  let blockerFunctions = new Map();
  // Flag to ignore the next history update, so we can revert the URL change on
  // a POP navigation that was blocked by the user without touching router state
  let unblockBlockerHistoryUpdate = undefined;
  // Initialize the router, all side effects should be kicked off from here.
  // Implemented as a Fluent API for ease of:
  //   let router = createRouter(init).initialize();
  function initialize() {
    // If history informs us of a POP navigation, start the navigation but do not update
    // state.  We'll update our own state once the navigation completes
    unlistenHistory = init.history.listen(_ref => {
      let {
        action: historyAction,
        location,
        delta
      } = _ref;
      // Ignore this event if it was just us resetting the URL from a
      // blocked POP navigation
      if (unblockBlockerHistoryUpdate) {
        unblockBlockerHistoryUpdate();
        unblockBlockerHistoryUpdate = undefined;
        return;
      }
      warning(blockerFunctions.size === 0 || delta != null, "You are trying to use a blocker on a POP navigation to a location " + "that was not created by @remix-run/router. This will fail silently in " + "production. This can happen if you are navigating outside the router " + "via `window.history.pushState`/`window.location.hash` instead of using " + "router navigation APIs.  This can also happen if you are using " + "createHashRouter and the user manually changes the URL.");
      let blockerKey = shouldBlockNavigation({
        currentLocation: state.location,
        nextLocation: location,
        historyAction
      });
      if (blockerKey && delta != null) {
        // Restore the URL to match the current UI, but don't update router state
        let nextHistoryUpdatePromise = new Promise(resolve => {
          unblockBlockerHistoryUpdate = resolve;
        });
        init.history.go(delta * -1);
        // Put the blocker into a blocked state
        updateBlocker(blockerKey, {
          state: "blocked",
          location,
          proceed() {
            updateBlocker(blockerKey, {
              state: "proceeding",
              proceed: undefined,
              reset: undefined,
              location
            });
            // Re-do the same POP navigation we just blocked, after the url
            // restoration is also complete.  See:
            // https://github.com/remix-run/react-router/issues/11613
            nextHistoryUpdatePromise.then(() => init.history.go(delta));
          },
          reset() {
            let blockers = new Map(state.blockers);
            blockers.set(blockerKey, IDLE_BLOCKER);
            updateState({
              blockers
            });
          }
        });
        return;
      }
      return startNavigation(historyAction, location);
    });
    if (isBrowser) {
      // FIXME: This feels gross.  How can we cleanup the lines between
      // scrollRestoration/appliedTransitions persistance?
      restoreAppliedTransitions(routerWindow, appliedViewTransitions);
      let _saveAppliedTransitions = () => persistAppliedTransitions(routerWindow, appliedViewTransitions);
      routerWindow.addEventListener("pagehide", _saveAppliedTransitions);
      removePageHideEventListener = () => routerWindow.removeEventListener("pagehide", _saveAppliedTransitions);
    }
    // Kick off initial data load if needed.  Use Pop to avoid modifying history
    // Note we don't do any handling of lazy here.  For SPA's it'll get handled
    // in the normal navigation flow.  For SSR it's expected that lazy modules are
    // resolved prior to router creation since we can't go into a fallbackElement
    // UI for SSR'd apps
    if (!state.initialized) {
      startNavigation(Action.Pop, state.location, {
        initialHydration: true
      });
    }
    return router;
  }
  // Clean up a router and it's side effects
  function dispose() {
    if (unlistenHistory) {
      unlistenHistory();
    }
    if (removePageHideEventListener) {
      removePageHideEventListener();
    }
    subscribers.clear();
    pendingNavigationController && pendingNavigationController.abort();
    state.fetchers.forEach((_, key) => deleteFetcher(key));
    state.blockers.forEach((_, key) => deleteBlocker(key));
  }
  // Subscribe to state updates for the router
  function subscribe(fn) {
    subscribers.add(fn);
    return () => subscribers.delete(fn);
  }
  // Update our state and notify the calling context of the change
  function updateState(newState, opts) {
    if (opts === void 0) {
      opts = {};
    }
    state = _extends({}, state, newState);
    // Prep fetcher cleanup so we can tell the UI which fetcher data entries
    // can be removed
    let completedFetchers = [];
    let deletedFetchersKeys = [];
    if (future.v7_fetcherPersist) {
      state.fetchers.forEach((fetcher, key) => {
        if (fetcher.state === "idle") {
          if (deletedFetchers.has(key)) {
            // Unmounted from the UI and can be totally removed
            deletedFetchersKeys.push(key);
          } else {
            // Returned to idle but still mounted in the UI, so semi-remains for
            // revalidations and such
            completedFetchers.push(key);
          }
        }
      });
    }
    // Remove any lingering deleted fetchers that have already been removed
    // from state.fetchers
    deletedFetchers.forEach(key => {
      if (!state.fetchers.has(key) && !fetchControllers.has(key)) {
        deletedFetchersKeys.push(key);
      }
    });
    // Iterate over a local copy so that if flushSync is used and we end up
    // removing and adding a new subscriber due to the useCallback dependencies,
    // we don't get ourselves into a loop calling the new subscriber immediately
    [...subscribers].forEach(subscriber => subscriber(state, {
      deletedFetchers: deletedFetchersKeys,
      viewTransitionOpts: opts.viewTransitionOpts,
      flushSync: opts.flushSync === true
    }));
    // Remove idle fetchers from state since we only care about in-flight fetchers.
    if (future.v7_fetcherPersist) {
      completedFetchers.forEach(key => state.fetchers.delete(key));
      deletedFetchersKeys.forEach(key => deleteFetcher(key));
    } else {
      // We already called deleteFetcher() on these, can remove them from this
      // Set now that we've handed the keys off to the data layer
      deletedFetchersKeys.forEach(key => deletedFetchers.delete(key));
    }
  }
  // Complete a navigation returning the state.navigation back to the IDLE_NAVIGATION
  // and setting state.[historyAction/location/matches] to the new route.
  // - Location is a required param
  // - Navigation will always be set to IDLE_NAVIGATION
  // - Can pass any other state in newState
  function completeNavigation(location, newState, _temp) {
    var _location$state, _location$state2;
    let {
      flushSync
    } = _temp === void 0 ? {} : _temp;
    // Deduce if we're in a loading/actionReload state:
    // - We have committed actionData in the store
    // - The current navigation was a mutation submission
    // - We're past the submitting state and into the loading state
    // - The location being loaded is not the result of a redirect
    let isActionReload = state.actionData != null && state.navigation.formMethod != null && isMutationMethod(state.navigation.formMethod) && state.navigation.state === "loading" && ((_location$state = location.state) == null ? void 0 : _location$state._isRedirect) !== true;
    let actionData;
    if (newState.actionData) {
      if (Object.keys(newState.actionData).length > 0) {
        actionData = newState.actionData;
      } else {
        // Empty actionData -> clear prior actionData due to an action error
        actionData = null;
      }
    } else if (isActionReload) {
      // Keep the current data if we're wrapping up the action reload
      actionData = state.actionData;
    } else {
      // Clear actionData on any other completed navigations
      actionData = null;
    }
    // Always preserve any existing loaderData from re-used routes
    let loaderData = newState.loaderData ? mergeLoaderData(state.loaderData, newState.loaderData, newState.matches || [], newState.errors) : state.loaderData;
    // On a successful navigation we can assume we got through all blockers
    // so we can start fresh
    let blockers = state.blockers;
    if (blockers.size > 0) {
      blockers = new Map(blockers);
      blockers.forEach((_, k) => blockers.set(k, IDLE_BLOCKER));
    }
    // Always respect the user flag.  Otherwise don't reset on mutation
    // submission navigations unless they redirect
    let preventScrollReset = pendingPreventScrollReset === true || state.navigation.formMethod != null && isMutationMethod(state.navigation.formMethod) && ((_location$state2 = location.state) == null ? void 0 : _location$state2._isRedirect) !== true;
    // Commit any in-flight routes at the end of the HMR revalidation "navigation"
    if (inFlightDataRoutes) {
      dataRoutes = inFlightDataRoutes;
      inFlightDataRoutes = undefined;
    }
    if (isUninterruptedRevalidation) ; else if (pendingAction === Action.Pop) ; else if (pendingAction === Action.Push) {
      init.history.push(location, location.state);
    } else if (pendingAction === Action.Replace) {
      init.history.replace(location, location.state);
    }
    let viewTransitionOpts;
    // On POP, enable transitions if they were enabled on the original navigation
    if (pendingAction === Action.Pop) {
      // Forward takes precedence so they behave like the original navigation
      let priorPaths = appliedViewTransitions.get(state.location.pathname);
      if (priorPaths && priorPaths.has(location.pathname)) {
        viewTransitionOpts = {
          currentLocation: state.location,
          nextLocation: location
        };
      } else if (appliedViewTransitions.has(location.pathname)) {
        // If we don't have a previous forward nav, assume we're popping back to
        // the new location and enable if that location previously enabled
        viewTransitionOpts = {
          currentLocation: location,
          nextLocation: state.location
        };
      }
    } else if (pendingViewTransitionEnabled) {
      // Store the applied transition on PUSH/REPLACE
      let toPaths = appliedViewTransitions.get(state.location.pathname);
      if (toPaths) {
        toPaths.add(location.pathname);
      } else {
        toPaths = new Set([location.pathname]);
        appliedViewTransitions.set(state.location.pathname, toPaths);
      }
      viewTransitionOpts = {
        currentLocation: state.location,
        nextLocation: location
      };
    }
    updateState(_extends({}, newState, {
      actionData,
      loaderData,
      historyAction: pendingAction,
      location,
      initialized: true,
      navigation: IDLE_NAVIGATION,
      revalidation: "idle",
      restoreScrollPosition: getSavedScrollPosition(location, newState.matches || state.matches),
      preventScrollReset,
      blockers
    }), {
      viewTransitionOpts,
      flushSync: flushSync === true
    });
    // Reset stateful navigation vars
    pendingAction = Action.Pop;
    pendingPreventScrollReset = false;
    pendingViewTransitionEnabled = false;
    isUninterruptedRevalidation = false;
    isRevalidationRequired = false;
    cancelledDeferredRoutes = [];
  }
  // Trigger a navigation event, which can either be a numerical POP or a PUSH
  // replace with an optional submission
  async function navigate(to, opts) {
    if (typeof to === "number") {
      init.history.go(to);
      return;
    }
    let normalizedPath = normalizeTo(state.location, state.matches, basename, future.v7_prependBasename, to, future.v7_relativeSplatPath, opts == null ? void 0 : opts.fromRouteId, opts == null ? void 0 : opts.relative);
    let {
      path,
      submission,
      error
    } = normalizeNavigateOptions(future.v7_normalizeFormMethod, false, normalizedPath, opts);
    let currentLocation = state.location;
    let nextLocation = createLocation(state.location, path, opts && opts.state);
    // When using navigate as a PUSH/REPLACE we aren't reading an already-encoded
    // URL from window.location, so we need to encode it here so the behavior
    // remains the same as POP and non-data-router usages.  new URL() does all
    // the same encoding we'd get from a history.pushState/window.location read
    // without having to touch history
    nextLocation = _extends({}, nextLocation, init.history.encodeLocation(nextLocation));
    let userReplace = opts && opts.replace != null ? opts.replace : undefined;
    let historyAction = Action.Push;
    if (userReplace === true) {
      historyAction = Action.Replace;
    } else if (userReplace === false) ; else if (submission != null && isMutationMethod(submission.formMethod) && submission.formAction === state.location.pathname + state.location.search) {
      // By default on submissions to the current location we REPLACE so that
      // users don't have to double-click the back button to get to the prior
      // location.  If the user redirects to a different location from the
      // action/loader this will be ignored and the redirect will be a PUSH
      historyAction = Action.Replace;
    }
    let preventScrollReset = opts && "preventScrollReset" in opts ? opts.preventScrollReset === true : undefined;
    let flushSync = (opts && opts.flushSync) === true;
    let blockerKey = shouldBlockNavigation({
      currentLocation,
      nextLocation,
      historyAction
    });
    if (blockerKey) {
      // Put the blocker into a blocked state
      updateBlocker(blockerKey, {
        state: "blocked",
        location: nextLocation,
        proceed() {
          updateBlocker(blockerKey, {
            state: "proceeding",
            proceed: undefined,
            reset: undefined,
            location: nextLocation
          });
          // Send the same navigation through
          navigate(to, opts);
        },
        reset() {
          let blockers = new Map(state.blockers);
          blockers.set(blockerKey, IDLE_BLOCKER);
          updateState({
            blockers
          });
        }
      });
      return;
    }
    return await startNavigation(historyAction, nextLocation, {
      submission,
      // Send through the formData serialization error if we have one so we can
      // render at the right error boundary after we match routes
      pendingError: error,
      preventScrollReset,
      replace: opts && opts.replace,
      enableViewTransition: opts && opts.viewTransition,
      flushSync
    });
  }
  // Revalidate all current loaders.  If a navigation is in progress or if this
  // is interrupted by a navigation, allow this to "succeed" by calling all
  // loaders during the next loader round
  function revalidate() {
    interruptActiveLoads();
    updateState({
      revalidation: "loading"
    });
    // If we're currently submitting an action, we don't need to start a new
    // navigation, we'll just let the follow up loader execution call all loaders
    if (state.navigation.state === "submitting") {
      return;
    }
    // If we're currently in an idle state, start a new navigation for the current
    // action/location and mark it as uninterrupted, which will skip the history
    // update in completeNavigation
    if (state.navigation.state === "idle") {
      startNavigation(state.historyAction, state.location, {
        startUninterruptedRevalidation: true
      });
      return;
    }
    // Otherwise, if we're currently in a loading state, just start a new
    // navigation to the navigation.location but do not trigger an uninterrupted
    // revalidation so that history correctly updates once the navigation completes
    startNavigation(pendingAction || state.historyAction, state.navigation.location, {
      overrideNavigation: state.navigation,
      // Proxy through any rending view transition
      enableViewTransition: pendingViewTransitionEnabled === true
    });
  }
  // Start a navigation to the given action/location.  Can optionally provide a
  // overrideNavigation which will override the normalLoad in the case of a redirect
  // navigation
  async function startNavigation(historyAction, location, opts) {
    // Abort any in-progress navigations and start a new one. Unset any ongoing
    // uninterrupted revalidations unless told otherwise, since we want this
    // new navigation to update history normally
    pendingNavigationController && pendingNavigationController.abort();
    pendingNavigationController = null;
    pendingAction = historyAction;
    isUninterruptedRevalidation = (opts && opts.startUninterruptedRevalidation) === true;
    // Save the current scroll position every time we start a new navigation,
    // and track whether we should reset scroll on completion
    saveScrollPosition(state.location, state.matches);
    pendingPreventScrollReset = (opts && opts.preventScrollReset) === true;
    pendingViewTransitionEnabled = (opts && opts.enableViewTransition) === true;
    let routesToUse = inFlightDataRoutes || dataRoutes;
    let loadingNavigation = opts && opts.overrideNavigation;
    let matches = opts != null && opts.initialHydration && state.matches && state.matches.length > 0 && !initialMatchesIsFOW ?
    // `matchRoutes()` has already been called if we're in here via `router.initialize()`
    state.matches : matchRoutes(routesToUse, location, basename);
    let flushSync = (opts && opts.flushSync) === true;
    // Short circuit if it's only a hash change and not a revalidation or
    // mutation submission.
    //
    // Ignore on initial page loads because since the initial hydration will always
    // be "same hash".  For example, on /page#hash and submit a <Form method="post">
    // which will default to a navigation to /page
    if (matches && state.initialized && !isRevalidationRequired && isHashChangeOnly(state.location, location) && !(opts && opts.submission && isMutationMethod(opts.submission.formMethod))) {
      completeNavigation(location, {
        matches
      }, {
        flushSync
      });
      return;
    }
    let fogOfWar = checkFogOfWar(matches, routesToUse, location.pathname);
    if (fogOfWar.active && fogOfWar.matches) {
      matches = fogOfWar.matches;
    }
    // Short circuit with a 404 on the root error boundary if we match nothing
    if (!matches) {
      let {
        error,
        notFoundMatches,
        route
      } = handleNavigational404(location.pathname);
      completeNavigation(location, {
        matches: notFoundMatches,
        loaderData: {},
        errors: {
          [route.id]: error
        }
      }, {
        flushSync
      });
      return;
    }
    // Create a controller/Request for this navigation
    pendingNavigationController = new AbortController();
    let request = createClientSideRequest(init.history, location, pendingNavigationController.signal, opts && opts.submission);
    let pendingActionResult;
    if (opts && opts.pendingError) {
      // If we have a pendingError, it means the user attempted a GET submission
      // with binary FormData so assign here and skip to handleLoaders.  That
      // way we handle calling loaders above the boundary etc.  It's not really
      // different from an actionError in that sense.
      pendingActionResult = [findNearestBoundary(matches).route.id, {
        type: ResultType.error,
        error: opts.pendingError
      }];
    } else if (opts && opts.submission && isMutationMethod(opts.submission.formMethod)) {
      // Call action if we received an action submission
      let actionResult = await handleAction(request, location, opts.submission, matches, fogOfWar.active, {
        replace: opts.replace,
        flushSync
      });
      if (actionResult.shortCircuited) {
        return;
      }
      // If we received a 404 from handleAction, it's because we couldn't lazily
      // discover the destination route so we don't want to call loaders
      if (actionResult.pendingActionResult) {
        let [routeId, result] = actionResult.pendingActionResult;
        if (isErrorResult(result) && isRouteErrorResponse(result.error) && result.error.status === 404) {
          pendingNavigationController = null;
          completeNavigation(location, {
            matches: actionResult.matches,
            loaderData: {},
            errors: {
              [routeId]: result.error
            }
          });
          return;
        }
      }
      matches = actionResult.matches || matches;
      pendingActionResult = actionResult.pendingActionResult;
      loadingNavigation = getLoadingNavigation(location, opts.submission);
      flushSync = false;
      // No need to do fog of war matching again on loader execution
      fogOfWar.active = false;
      // Create a GET request for the loaders
      request = createClientSideRequest(init.history, request.url, request.signal);
    }
    // Call loaders
    let {
      shortCircuited,
      matches: updatedMatches,
      loaderData,
      errors
    } = await handleLoaders(request, location, matches, fogOfWar.active, loadingNavigation, opts && opts.submission, opts && opts.fetcherSubmission, opts && opts.replace, opts && opts.initialHydration === true, flushSync, pendingActionResult);
    if (shortCircuited) {
      return;
    }
    // Clean up now that the action/loaders have completed.  Don't clean up if
    // we short circuited because pendingNavigationController will have already
    // been assigned to a new controller for the next navigation
    pendingNavigationController = null;
    completeNavigation(location, _extends({
      matches: updatedMatches || matches
    }, getActionDataForCommit(pendingActionResult), {
      loaderData,
      errors
    }));
  }
  // Call the action matched by the leaf route for this navigation and handle
  // redirects/errors
  async function handleAction(request, location, submission, matches, isFogOfWar, opts) {
    if (opts === void 0) {
      opts = {};
    }
    interruptActiveLoads();
    // Put us in a submitting state
    let navigation = getSubmittingNavigation(location, submission);
    updateState({
      navigation
    }, {
      flushSync: opts.flushSync === true
    });
    if (isFogOfWar) {
      let discoverResult = await discoverRoutes(matches, location.pathname, request.signal);
      if (discoverResult.type === "aborted") {
        return {
          shortCircuited: true
        };
      } else if (discoverResult.type === "error") {
        let boundaryId = findNearestBoundary(discoverResult.partialMatches).route.id;
        return {
          matches: discoverResult.partialMatches,
          pendingActionResult: [boundaryId, {
            type: ResultType.error,
            error: discoverResult.error
          }]
        };
      } else if (!discoverResult.matches) {
        let {
          notFoundMatches,
          error,
          route
        } = handleNavigational404(location.pathname);
        return {
          matches: notFoundMatches,
          pendingActionResult: [route.id, {
            type: ResultType.error,
            error
          }]
        };
      } else {
        matches = discoverResult.matches;
      }
    }
    // Call our action and get the result
    let result;
    let actionMatch = getTargetMatch(matches, location);
    if (!actionMatch.route.action && !actionMatch.route.lazy) {
      result = {
        type: ResultType.error,
        error: getInternalRouterError(405, {
          method: request.method,
          pathname: location.pathname,
          routeId: actionMatch.route.id
        })
      };
    } else {
      let results = await callDataStrategy("action", state, request, [actionMatch], matches, null);
      result = results[actionMatch.route.id];
      if (request.signal.aborted) {
        return {
          shortCircuited: true
        };
      }
    }
    if (isRedirectResult(result)) {
      let replace;
      if (opts && opts.replace != null) {
        replace = opts.replace;
      } else {
        // If the user didn't explicity indicate replace behavior, replace if
        // we redirected to the exact same location we're currently at to avoid
        // double back-buttons
        let location = normalizeRedirectLocation(result.response.headers.get("Location"), new URL(request.url), basename, init.history);
        replace = location === state.location.pathname + state.location.search;
      }
      await startRedirectNavigation(request, result, true, {
        submission,
        replace
      });
      return {
        shortCircuited: true
      };
    }
    if (isDeferredResult(result)) {
      throw getInternalRouterError(400, {
        type: "defer-action"
      });
    }
    if (isErrorResult(result)) {
      // Store off the pending error - we use it to determine which loaders
      // to call and will commit it when we complete the navigation
      let boundaryMatch = findNearestBoundary(matches, actionMatch.route.id);
      // By default, all submissions to the current location are REPLACE
      // navigations, but if the action threw an error that'll be rendered in
      // an errorElement, we fall back to PUSH so that the user can use the
      // back button to get back to the pre-submission form location to try
      // again
      if ((opts && opts.replace) !== true) {
        pendingAction = Action.Push;
      }
      return {
        matches,
        pendingActionResult: [boundaryMatch.route.id, result]
      };
    }
    return {
      matches,
      pendingActionResult: [actionMatch.route.id, result]
    };
  }
  // Call all applicable loaders for the given matches, handling redirects,
  // errors, etc.
  async function handleLoaders(request, location, matches, isFogOfWar, overrideNavigation, submission, fetcherSubmission, replace, initialHydration, flushSync, pendingActionResult) {
    // Figure out the right navigation we want to use for data loading
    let loadingNavigation = overrideNavigation || getLoadingNavigation(location, submission);
    // If this was a redirect from an action we don't have a "submission" but
    // we have it on the loading navigation so use that if available
    let activeSubmission = submission || fetcherSubmission || getSubmissionFromNavigation(loadingNavigation);
    // If this is an uninterrupted revalidation, we remain in our current idle
    // state.  If not, we need to switch to our loading state and load data,
    // preserving any new action data or existing action data (in the case of
    // a revalidation interrupting an actionReload)
    // If we have partialHydration enabled, then don't update the state for the
    // initial data load since it's not a "navigation"
    let shouldUpdateNavigationState = !isUninterruptedRevalidation && (!future.v7_partialHydration || !initialHydration);
    // When fog of war is enabled, we enter our `loading` state earlier so we
    // can discover new routes during the `loading` state.  We skip this if
    // we've already run actions since we would have done our matching already.
    // If the children() function threw then, we want to proceed with the
    // partial matches it discovered.
    if (isFogOfWar) {
      if (shouldUpdateNavigationState) {
        let actionData = getUpdatedActionData(pendingActionResult);
        updateState(_extends({
          navigation: loadingNavigation
        }, actionData !== undefined ? {
          actionData
        } : {}), {
          flushSync
        });
      }
      let discoverResult = await discoverRoutes(matches, location.pathname, request.signal);
      if (discoverResult.type === "aborted") {
        return {
          shortCircuited: true
        };
      } else if (discoverResult.type === "error") {
        let boundaryId = findNearestBoundary(discoverResult.partialMatches).route.id;
        return {
          matches: discoverResult.partialMatches,
          loaderData: {},
          errors: {
            [boundaryId]: discoverResult.error
          }
        };
      } else if (!discoverResult.matches) {
        let {
          error,
          notFoundMatches,
          route
        } = handleNavigational404(location.pathname);
        return {
          matches: notFoundMatches,
          loaderData: {},
          errors: {
            [route.id]: error
          }
        };
      } else {
        matches = discoverResult.matches;
      }
    }
    let routesToUse = inFlightDataRoutes || dataRoutes;
    let [matchesToLoad, revalidatingFetchers] = getMatchesToLoad(init.history, state, matches, activeSubmission, location, future.v7_partialHydration && initialHydration === true, future.v7_skipActionErrorRevalidation, isRevalidationRequired, cancelledDeferredRoutes, cancelledFetcherLoads, deletedFetchers, fetchLoadMatches, fetchRedirectIds, routesToUse, basename, pendingActionResult);
    // Cancel pending deferreds for no-longer-matched routes or routes we're
    // about to reload.  Note that if this is an action reload we would have
    // already cancelled all pending deferreds so this would be a no-op
    cancelActiveDeferreds(routeId => !(matches && matches.some(m => m.route.id === routeId)) || matchesToLoad && matchesToLoad.some(m => m.route.id === routeId));
    pendingNavigationLoadId = ++incrementingLoadId;
    // Short circuit if we have no loaders to run
    if (matchesToLoad.length === 0 && revalidatingFetchers.length === 0) {
      let updatedFetchers = markFetchRedirectsDone();
      completeNavigation(location, _extends({
        matches,
        loaderData: {},
        // Commit pending error if we're short circuiting
        errors: pendingActionResult && isErrorResult(pendingActionResult[1]) ? {
          [pendingActionResult[0]]: pendingActionResult[1].error
        } : null
      }, getActionDataForCommit(pendingActionResult), updatedFetchers ? {
        fetchers: new Map(state.fetchers)
      } : {}), {
        flushSync
      });
      return {
        shortCircuited: true
      };
    }
    if (shouldUpdateNavigationState) {
      let updates = {};
      if (!isFogOfWar) {
        // Only update navigation/actionNData if we didn't already do it above
        updates.navigation = loadingNavigation;
        let actionData = getUpdatedActionData(pendingActionResult);
        if (actionData !== undefined) {
          updates.actionData = actionData;
        }
      }
      if (revalidatingFetchers.length > 0) {
        updates.fetchers = getUpdatedRevalidatingFetchers(revalidatingFetchers);
      }
      updateState(updates, {
        flushSync
      });
    }
    revalidatingFetchers.forEach(rf => {
      abortFetcher(rf.key);
      if (rf.controller) {
        // Fetchers use an independent AbortController so that aborting a fetcher
        // (via deleteFetcher) does not abort the triggering navigation that
        // triggered the revalidation
        fetchControllers.set(rf.key, rf.controller);
      }
    });
    // Proxy navigation abort through to revalidation fetchers
    let abortPendingFetchRevalidations = () => revalidatingFetchers.forEach(f => abortFetcher(f.key));
    if (pendingNavigationController) {
      pendingNavigationController.signal.addEventListener("abort", abortPendingFetchRevalidations);
    }
    let {
      loaderResults,
      fetcherResults
    } = await callLoadersAndMaybeResolveData(state, matches, matchesToLoad, revalidatingFetchers, request);
    if (request.signal.aborted) {
      return {
        shortCircuited: true
      };
    }
    // Clean up _after_ loaders have completed.  Don't clean up if we short
    // circuited because fetchControllers would have been aborted and
    // reassigned to new controllers for the next navigation
    if (pendingNavigationController) {
      pendingNavigationController.signal.removeEventListener("abort", abortPendingFetchRevalidations);
    }
    revalidatingFetchers.forEach(rf => fetchControllers.delete(rf.key));
    // If any loaders returned a redirect Response, start a new REPLACE navigation
    let redirect = findRedirect(loaderResults);
    if (redirect) {
      await startRedirectNavigation(request, redirect.result, true, {
        replace
      });
      return {
        shortCircuited: true
      };
    }
    redirect = findRedirect(fetcherResults);
    if (redirect) {
      // If this redirect came from a fetcher make sure we mark it in
      // fetchRedirectIds so it doesn't get revalidated on the next set of
      // loader executions
      fetchRedirectIds.add(redirect.key);
      await startRedirectNavigation(request, redirect.result, true, {
        replace
      });
      return {
        shortCircuited: true
      };
    }
    // Process and commit output from loaders
    let {
      loaderData,
      errors
    } = processLoaderData(state, matches, loaderResults, pendingActionResult, revalidatingFetchers, fetcherResults, activeDeferreds);
    // Wire up subscribers to update loaderData as promises settle
    activeDeferreds.forEach((deferredData, routeId) => {
      deferredData.subscribe(aborted => {
        // Note: No need to updateState here since the TrackedPromise on
        // loaderData is stable across resolve/reject
        // Remove this instance if we were aborted or if promises have settled
        if (aborted || deferredData.done) {
          activeDeferreds.delete(routeId);
        }
      });
    });
    // Preserve SSR errors during partial hydration
    if (future.v7_partialHydration && initialHydration && state.errors) {
      errors = _extends({}, state.errors, errors);
    }
    let updatedFetchers = markFetchRedirectsDone();
    let didAbortFetchLoads = abortStaleFetchLoads(pendingNavigationLoadId);
    let shouldUpdateFetchers = updatedFetchers || didAbortFetchLoads || revalidatingFetchers.length > 0;
    return _extends({
      matches,
      loaderData,
      errors
    }, shouldUpdateFetchers ? {
      fetchers: new Map(state.fetchers)
    } : {});
  }
  function getUpdatedActionData(pendingActionResult) {
    if (pendingActionResult && !isErrorResult(pendingActionResult[1])) {
      // This is cast to `any` currently because `RouteData`uses any and it
      // would be a breaking change to use any.
      // TODO: v7 - change `RouteData` to use `unknown` instead of `any`
      return {
        [pendingActionResult[0]]: pendingActionResult[1].data
      };
    } else if (state.actionData) {
      if (Object.keys(state.actionData).length === 0) {
        return null;
      } else {
        return state.actionData;
      }
    }
  }
  function getUpdatedRevalidatingFetchers(revalidatingFetchers) {
    revalidatingFetchers.forEach(rf => {
      let fetcher = state.fetchers.get(rf.key);
      let revalidatingFetcher = getLoadingFetcher(undefined, fetcher ? fetcher.data : undefined);
      state.fetchers.set(rf.key, revalidatingFetcher);
    });
    return new Map(state.fetchers);
  }
  // Trigger a fetcher load/submit for the given fetcher key
  function fetch(key, routeId, href, opts) {
    if (isServer) {
      throw new Error("router.fetch() was called during the server render, but it shouldn't be. " + "You are likely calling a useFetcher() method in the body of your component. " + "Try moving it to a useEffect or a callback.");
    }
    abortFetcher(key);
    let flushSync = (opts && opts.flushSync) === true;
    let routesToUse = inFlightDataRoutes || dataRoutes;
    let normalizedPath = normalizeTo(state.location, state.matches, basename, future.v7_prependBasename, href, future.v7_relativeSplatPath, routeId, opts == null ? void 0 : opts.relative);
    let matches = matchRoutes(routesToUse, normalizedPath, basename);
    let fogOfWar = checkFogOfWar(matches, routesToUse, normalizedPath);
    if (fogOfWar.active && fogOfWar.matches) {
      matches = fogOfWar.matches;
    }
    if (!matches) {
      setFetcherError(key, routeId, getInternalRouterError(404, {
        pathname: normalizedPath
      }), {
        flushSync
      });
      return;
    }
    let {
      path,
      submission,
      error
    } = normalizeNavigateOptions(future.v7_normalizeFormMethod, true, normalizedPath, opts);
    if (error) {
      setFetcherError(key, routeId, error, {
        flushSync
      });
      return;
    }
    let match = getTargetMatch(matches, path);
    let preventScrollReset = (opts && opts.preventScrollReset) === true;
    if (submission && isMutationMethod(submission.formMethod)) {
      handleFetcherAction(key, routeId, path, match, matches, fogOfWar.active, flushSync, preventScrollReset, submission);
      return;
    }
    // Store off the match so we can call it's shouldRevalidate on subsequent
    // revalidations
    fetchLoadMatches.set(key, {
      routeId,
      path
    });
    handleFetcherLoader(key, routeId, path, match, matches, fogOfWar.active, flushSync, preventScrollReset, submission);
  }
  // Call the action for the matched fetcher.submit(), and then handle redirects,
  // errors, and revalidation
  async function handleFetcherAction(key, routeId, path, match, requestMatches, isFogOfWar, flushSync, preventScrollReset, submission) {
    interruptActiveLoads();
    fetchLoadMatches.delete(key);
    function detectAndHandle405Error(m) {
      if (!m.route.action && !m.route.lazy) {
        let error = getInternalRouterError(405, {
          method: submission.formMethod,
          pathname: path,
          routeId: routeId
        });
        setFetcherError(key, routeId, error, {
          flushSync
        });
        return true;
      }
      return false;
    }
    if (!isFogOfWar && detectAndHandle405Error(match)) {
      return;
    }
    // Put this fetcher into it's submitting state
    let existingFetcher = state.fetchers.get(key);
    updateFetcherState(key, getSubmittingFetcher(submission, existingFetcher), {
      flushSync
    });
    let abortController = new AbortController();
    let fetchRequest = createClientSideRequest(init.history, path, abortController.signal, submission);
    if (isFogOfWar) {
      let discoverResult = await discoverRoutes(requestMatches, new URL(fetchRequest.url).pathname, fetchRequest.signal, key);
      if (discoverResult.type === "aborted") {
        return;
      } else if (discoverResult.type === "error") {
        setFetcherError(key, routeId, discoverResult.error, {
          flushSync
        });
        return;
      } else if (!discoverResult.matches) {
        setFetcherError(key, routeId, getInternalRouterError(404, {
          pathname: path
        }), {
          flushSync
        });
        return;
      } else {
        requestMatches = discoverResult.matches;
        match = getTargetMatch(requestMatches, path);
        if (detectAndHandle405Error(match)) {
          return;
        }
      }
    }
    // Call the action for the fetcher
    fetchControllers.set(key, abortController);
    let originatingLoadId = incrementingLoadId;
    let actionResults = await callDataStrategy("action", state, fetchRequest, [match], requestMatches, key);
    let actionResult = actionResults[match.route.id];
    if (fetchRequest.signal.aborted) {
      // We can delete this so long as we weren't aborted by our own fetcher
      // re-submit which would have put _new_ controller is in fetchControllers
      if (fetchControllers.get(key) === abortController) {
        fetchControllers.delete(key);
      }
      return;
    }
    // When using v7_fetcherPersist, we don't want errors bubbling up to the UI
    // or redirects processed for unmounted fetchers so we just revert them to
    // idle
    if (future.v7_fetcherPersist && deletedFetchers.has(key)) {
      if (isRedirectResult(actionResult) || isErrorResult(actionResult)) {
        updateFetcherState(key, getDoneFetcher(undefined));
        return;
      }
      // Let SuccessResult's fall through for revalidation
    } else {
      if (isRedirectResult(actionResult)) {
        fetchControllers.delete(key);
        if (pendingNavigationLoadId > originatingLoadId) {
          // A new navigation was kicked off after our action started, so that
          // should take precedence over this redirect navigation.  We already
          // set isRevalidationRequired so all loaders for the new route should
          // fire unless opted out via shouldRevalidate
          updateFetcherState(key, getDoneFetcher(undefined));
          return;
        } else {
          fetchRedirectIds.add(key);
          updateFetcherState(key, getLoadingFetcher(submission));
          return startRedirectNavigation(fetchRequest, actionResult, false, {
            fetcherSubmission: submission,
            preventScrollReset
          });
        }
      }
      // Process any non-redirect errors thrown
      if (isErrorResult(actionResult)) {
        setFetcherError(key, routeId, actionResult.error);
        return;
      }
    }
    if (isDeferredResult(actionResult)) {
      throw getInternalRouterError(400, {
        type: "defer-action"
      });
    }
    // Start the data load for current matches, or the next location if we're
    // in the middle of a navigation
    let nextLocation = state.navigation.location || state.location;
    let revalidationRequest = createClientSideRequest(init.history, nextLocation, abortController.signal);
    let routesToUse = inFlightDataRoutes || dataRoutes;
    let matches = state.navigation.state !== "idle" ? matchRoutes(routesToUse, state.navigation.location, basename) : state.matches;
    invariant(matches, "Didn't find any matches after fetcher action");
    let loadId = ++incrementingLoadId;
    fetchReloadIds.set(key, loadId);
    let loadFetcher = getLoadingFetcher(submission, actionResult.data);
    state.fetchers.set(key, loadFetcher);
    let [matchesToLoad, revalidatingFetchers] = getMatchesToLoad(init.history, state, matches, submission, nextLocation, false, future.v7_skipActionErrorRevalidation, isRevalidationRequired, cancelledDeferredRoutes, cancelledFetcherLoads, deletedFetchers, fetchLoadMatches, fetchRedirectIds, routesToUse, basename, [match.route.id, actionResult]);
    // Put all revalidating fetchers into the loading state, except for the
    // current fetcher which we want to keep in it's current loading state which
    // contains it's action submission info + action data
    revalidatingFetchers.filter(rf => rf.key !== key).forEach(rf => {
      let staleKey = rf.key;
      let existingFetcher = state.fetchers.get(staleKey);
      let revalidatingFetcher = getLoadingFetcher(undefined, existingFetcher ? existingFetcher.data : undefined);
      state.fetchers.set(staleKey, revalidatingFetcher);
      abortFetcher(staleKey);
      if (rf.controller) {
        fetchControllers.set(staleKey, rf.controller);
      }
    });
    updateState({
      fetchers: new Map(state.fetchers)
    });
    let abortPendingFetchRevalidations = () => revalidatingFetchers.forEach(rf => abortFetcher(rf.key));
    abortController.signal.addEventListener("abort", abortPendingFetchRevalidations);
    let {
      loaderResults,
      fetcherResults
    } = await callLoadersAndMaybeResolveData(state, matches, matchesToLoad, revalidatingFetchers, revalidationRequest);
    if (abortController.signal.aborted) {
      return;
    }
    abortController.signal.removeEventListener("abort", abortPendingFetchRevalidations);
    fetchReloadIds.delete(key);
    fetchControllers.delete(key);
    revalidatingFetchers.forEach(r => fetchControllers.delete(r.key));
    let redirect = findRedirect(loaderResults);
    if (redirect) {
      return startRedirectNavigation(revalidationRequest, redirect.result, false, {
        preventScrollReset
      });
    }
    redirect = findRedirect(fetcherResults);
    if (redirect) {
      // If this redirect came from a fetcher make sure we mark it in
      // fetchRedirectIds so it doesn't get revalidated on the next set of
      // loader executions
      fetchRedirectIds.add(redirect.key);
      return startRedirectNavigation(revalidationRequest, redirect.result, false, {
        preventScrollReset
      });
    }
    // Process and commit output from loaders
    let {
      loaderData,
      errors
    } = processLoaderData(state, matches, loaderResults, undefined, revalidatingFetchers, fetcherResults, activeDeferreds);
    // Since we let revalidations complete even if the submitting fetcher was
    // deleted, only put it back to idle if it hasn't been deleted
    if (state.fetchers.has(key)) {
      let doneFetcher = getDoneFetcher(actionResult.data);
      state.fetchers.set(key, doneFetcher);
    }
    abortStaleFetchLoads(loadId);
    // If we are currently in a navigation loading state and this fetcher is
    // more recent than the navigation, we want the newer data so abort the
    // navigation and complete it with the fetcher data
    if (state.navigation.state === "loading" && loadId > pendingNavigationLoadId) {
      invariant(pendingAction, "Expected pending action");
      pendingNavigationController && pendingNavigationController.abort();
      completeNavigation(state.navigation.location, {
        matches,
        loaderData,
        errors,
        fetchers: new Map(state.fetchers)
      });
    } else {
      // otherwise just update with the fetcher data, preserving any existing
      // loaderData for loaders that did not need to reload.  We have to
      // manually merge here since we aren't going through completeNavigation
      updateState({
        errors,
        loaderData: mergeLoaderData(state.loaderData, loaderData, matches, errors),
        fetchers: new Map(state.fetchers)
      });
      isRevalidationRequired = false;
    }
  }
  // Call the matched loader for fetcher.load(), handling redirects, errors, etc.
  async function handleFetcherLoader(key, routeId, path, match, matches, isFogOfWar, flushSync, preventScrollReset, submission) {
    let existingFetcher = state.fetchers.get(key);
    updateFetcherState(key, getLoadingFetcher(submission, existingFetcher ? existingFetcher.data : undefined), {
      flushSync
    });
    let abortController = new AbortController();
    let fetchRequest = createClientSideRequest(init.history, path, abortController.signal);
    if (isFogOfWar) {
      let discoverResult = await discoverRoutes(matches, new URL(fetchRequest.url).pathname, fetchRequest.signal, key);
      if (discoverResult.type === "aborted") {
        return;
      } else if (discoverResult.type === "error") {
        setFetcherError(key, routeId, discoverResult.error, {
          flushSync
        });
        return;
      } else if (!discoverResult.matches) {
        setFetcherError(key, routeId, getInternalRouterError(404, {
          pathname: path
        }), {
          flushSync
        });
        return;
      } else {
        matches = discoverResult.matches;
        match = getTargetMatch(matches, path);
      }
    }
    // Call the loader for this fetcher route match
    fetchControllers.set(key, abortController);
    let originatingLoadId = incrementingLoadId;
    let results = await callDataStrategy("loader", state, fetchRequest, [match], matches, key);
    let result = results[match.route.id];
    // Deferred isn't supported for fetcher loads, await everything and treat it
    // as a normal load.  resolveDeferredData will return undefined if this
    // fetcher gets aborted, so we just leave result untouched and short circuit
    // below if that happens
    if (isDeferredResult(result)) {
      result = (await resolveDeferredData(result, fetchRequest.signal, true)) || result;
    }
    // We can delete this so long as we weren't aborted by our our own fetcher
    // re-load which would have put _new_ controller is in fetchControllers
    if (fetchControllers.get(key) === abortController) {
      fetchControllers.delete(key);
    }
    if (fetchRequest.signal.aborted) {
      return;
    }
    // We don't want errors bubbling up or redirects followed for unmounted
    // fetchers, so short circuit here if it was removed from the UI
    if (deletedFetchers.has(key)) {
      updateFetcherState(key, getDoneFetcher(undefined));
      return;
    }
    // If the loader threw a redirect Response, start a new REPLACE navigation
    if (isRedirectResult(result)) {
      if (pendingNavigationLoadId > originatingLoadId) {
        // A new navigation was kicked off after our loader started, so that
        // should take precedence over this redirect navigation
        updateFetcherState(key, getDoneFetcher(undefined));
        return;
      } else {
        fetchRedirectIds.add(key);
        await startRedirectNavigation(fetchRequest, result, false, {
          preventScrollReset
        });
        return;
      }
    }
    // Process any non-redirect errors thrown
    if (isErrorResult(result)) {
      setFetcherError(key, routeId, result.error);
      return;
    }
    invariant(!isDeferredResult(result), "Unhandled fetcher deferred data");
    // Put the fetcher back into an idle state
    updateFetcherState(key, getDoneFetcher(result.data));
  }
  /**
   * Utility function to handle redirects returned from an action or loader.
   * Normally, a redirect "replaces" the navigation that triggered it.  So, for
   * example:
   *
   *  - user is on /a
   *  - user clicks a link to /b
   *  - loader for /b redirects to /c
   *
   * In a non-JS app the browser would track the in-flight navigation to /b and
   * then replace it with /c when it encountered the redirect response.  In
   * the end it would only ever update the URL bar with /c.
   *
   * In client-side routing using pushState/replaceState, we aim to emulate
   * this behavior and we also do not update history until the end of the
   * navigation (including processed redirects).  This means that we never
   * actually touch history until we've processed redirects, so we just use
   * the history action from the original navigation (PUSH or REPLACE).
   */
  async function startRedirectNavigation(request, redirect, isNavigation, _temp2) {
    let {
      submission,
      fetcherSubmission,
      preventScrollReset,
      replace
    } = _temp2 === void 0 ? {} : _temp2;
    if (redirect.response.headers.has("X-Remix-Revalidate")) {
      isRevalidationRequired = true;
    }
    let location = redirect.response.headers.get("Location");
    invariant(location, "Expected a Location header on the redirect Response");
    location = normalizeRedirectLocation(location, new URL(request.url), basename, init.history);
    let redirectLocation = createLocation(state.location, location, {
      _isRedirect: true
    });
    if (isBrowser) {
      let isDocumentReload = false;
      if (redirect.response.headers.has("X-Remix-Reload-Document")) {
        // Hard reload if the response contained X-Remix-Reload-Document
        isDocumentReload = true;
      } else if (ABSOLUTE_URL_REGEX.test(location)) {
        const url = init.history.createURL(location);
        isDocumentReload =
        // Hard reload if it's an absolute URL to a new origin
        url.origin !== routerWindow.location.origin ||
        // Hard reload if it's an absolute URL that does not match our basename
        stripBasename(url.pathname, basename) == null;
      }
      if (isDocumentReload) {
        if (replace) {
          routerWindow.location.replace(location);
        } else {
          routerWindow.location.assign(location);
        }
        return;
      }
    }
    // There's no need to abort on redirects, since we don't detect the
    // redirect until the action/loaders have settled
    pendingNavigationController = null;
    let redirectHistoryAction = replace === true || redirect.response.headers.has("X-Remix-Replace") ? Action.Replace : Action.Push;
    // Use the incoming submission if provided, fallback on the active one in
    // state.navigation
    let {
      formMethod,
      formAction,
      formEncType
    } = state.navigation;
    if (!submission && !fetcherSubmission && formMethod && formAction && formEncType) {
      submission = getSubmissionFromNavigation(state.navigation);
    }
    // If this was a 307/308 submission we want to preserve the HTTP method and
    // re-submit the GET/POST/PUT/PATCH/DELETE as a submission navigation to the
    // redirected location
    let activeSubmission = submission || fetcherSubmission;
    if (redirectPreserveMethodStatusCodes.has(redirect.response.status) && activeSubmission && isMutationMethod(activeSubmission.formMethod)) {
      await startNavigation(redirectHistoryAction, redirectLocation, {
        submission: _extends({}, activeSubmission, {
          formAction: location
        }),
        // Preserve these flags across redirects
        preventScrollReset: preventScrollReset || pendingPreventScrollReset,
        enableViewTransition: isNavigation ? pendingViewTransitionEnabled : undefined
      });
    } else {
      // If we have a navigation submission, we will preserve it through the
      // redirect navigation
      let overrideNavigation = getLoadingNavigation(redirectLocation, submission);
      await startNavigation(redirectHistoryAction, redirectLocation, {
        overrideNavigation,
        // Send fetcher submissions through for shouldRevalidate
        fetcherSubmission,
        // Preserve these flags across redirects
        preventScrollReset: preventScrollReset || pendingPreventScrollReset,
        enableViewTransition: isNavigation ? pendingViewTransitionEnabled : undefined
      });
    }
  }
  // Utility wrapper for calling dataStrategy client-side without having to
  // pass around the manifest, mapRouteProperties, etc.
  async function callDataStrategy(type, state, request, matchesToLoad, matches, fetcherKey) {
    let results;
    let dataResults = {};
    try {
      results = await callDataStrategyImpl(dataStrategyImpl, type, state, request, matchesToLoad, matches, fetcherKey, manifest, mapRouteProperties);
    } catch (e) {
      // If the outer dataStrategy method throws, just return the error for all
      // matches - and it'll naturally bubble to the root
      matchesToLoad.forEach(m => {
        dataResults[m.route.id] = {
          type: ResultType.error,
          error: e
        };
      });
      return dataResults;
    }
    for (let [routeId, result] of Object.entries(results)) {
      if (isRedirectDataStrategyResultResult(result)) {
        let response = result.result;
        dataResults[routeId] = {
          type: ResultType.redirect,
          response: normalizeRelativeRoutingRedirectResponse(response, request, routeId, matches, basename, future.v7_relativeSplatPath)
        };
      } else {
        dataResults[routeId] = await convertDataStrategyResultToDataResult(result);
      }
    }
    return dataResults;
  }
  async function callLoadersAndMaybeResolveData(state, matches, matchesToLoad, fetchersToLoad, request) {
    let currentMatches = state.matches;
    // Kick off loaders and fetchers in parallel
    let loaderResultsPromise = callDataStrategy("loader", state, request, matchesToLoad, matches, null);
    let fetcherResultsPromise = Promise.all(fetchersToLoad.map(async f => {
      if (f.matches && f.match && f.controller) {
        let results = await callDataStrategy("loader", state, createClientSideRequest(init.history, f.path, f.controller.signal), [f.match], f.matches, f.key);
        let result = results[f.match.route.id];
        // Fetcher results are keyed by fetcher key from here on out, not routeId
        return {
          [f.key]: result
        };
      } else {
        return Promise.resolve({
          [f.key]: {
            type: ResultType.error,
            error: getInternalRouterError(404, {
              pathname: f.path
            })
          }
        });
      }
    }));
    let loaderResults = await loaderResultsPromise;
    let fetcherResults = (await fetcherResultsPromise).reduce((acc, r) => Object.assign(acc, r), {});
    await Promise.all([resolveNavigationDeferredResults(matches, loaderResults, request.signal, currentMatches, state.loaderData), resolveFetcherDeferredResults(matches, fetcherResults, fetchersToLoad)]);
    return {
      loaderResults,
      fetcherResults
    };
  }
  function interruptActiveLoads() {
    // Every interruption triggers a revalidation
    isRevalidationRequired = true;
    // Cancel pending route-level deferreds and mark cancelled routes for
    // revalidation
    cancelledDeferredRoutes.push(...cancelActiveDeferreds());
    // Abort in-flight fetcher loads
    fetchLoadMatches.forEach((_, key) => {
      if (fetchControllers.has(key)) {
        cancelledFetcherLoads.add(key);
      }
      abortFetcher(key);
    });
  }
  function updateFetcherState(key, fetcher, opts) {
    if (opts === void 0) {
      opts = {};
    }
    state.fetchers.set(key, fetcher);
    updateState({
      fetchers: new Map(state.fetchers)
    }, {
      flushSync: (opts && opts.flushSync) === true
    });
  }
  function setFetcherError(key, routeId, error, opts) {
    if (opts === void 0) {
      opts = {};
    }
    let boundaryMatch = findNearestBoundary(state.matches, routeId);
    deleteFetcher(key);
    updateState({
      errors: {
        [boundaryMatch.route.id]: error
      },
      fetchers: new Map(state.fetchers)
    }, {
      flushSync: (opts && opts.flushSync) === true
    });
  }
  function getFetcher(key) {
    activeFetchers.set(key, (activeFetchers.get(key) || 0) + 1);
    // If this fetcher was previously marked for deletion, unmark it since we
    // have a new instance
    if (deletedFetchers.has(key)) {
      deletedFetchers.delete(key);
    }
    return state.fetchers.get(key) || IDLE_FETCHER;
  }
  function deleteFetcher(key) {
    let fetcher = state.fetchers.get(key);
    // Don't abort the controller if this is a deletion of a fetcher.submit()
    // in it's loading phase since - we don't want to abort the corresponding
    // revalidation and want them to complete and land
    if (fetchControllers.has(key) && !(fetcher && fetcher.state === "loading" && fetchReloadIds.has(key))) {
      abortFetcher(key);
    }
    fetchLoadMatches.delete(key);
    fetchReloadIds.delete(key);
    fetchRedirectIds.delete(key);
    // If we opted into the flag we can clear this now since we're calling
    // deleteFetcher() at the end of updateState() and we've already handed the
    // deleted fetcher keys off to the data layer.
    // If not, we're eagerly calling deleteFetcher() and we need to keep this
    // Set populated until the next updateState call, and we'll clear
    // `deletedFetchers` then
    if (future.v7_fetcherPersist) {
      deletedFetchers.delete(key);
    }
    cancelledFetcherLoads.delete(key);
    state.fetchers.delete(key);
  }
  function deleteFetcherAndUpdateState(key) {
    let count = (activeFetchers.get(key) || 0) - 1;
    if (count <= 0) {
      activeFetchers.delete(key);
      deletedFetchers.add(key);
      if (!future.v7_fetcherPersist) {
        deleteFetcher(key);
      }
    } else {
      activeFetchers.set(key, count);
    }
    updateState({
      fetchers: new Map(state.fetchers)
    });
  }
  function abortFetcher(key) {
    let controller = fetchControllers.get(key);
    if (controller) {
      controller.abort();
      fetchControllers.delete(key);
    }
  }
  function markFetchersDone(keys) {
    for (let key of keys) {
      let fetcher = getFetcher(key);
      let doneFetcher = getDoneFetcher(fetcher.data);
      state.fetchers.set(key, doneFetcher);
    }
  }
  function markFetchRedirectsDone() {
    let doneKeys = [];
    let updatedFetchers = false;
    for (let key of fetchRedirectIds) {
      let fetcher = state.fetchers.get(key);
      invariant(fetcher, "Expected fetcher: " + key);
      if (fetcher.state === "loading") {
        fetchRedirectIds.delete(key);
        doneKeys.push(key);
        updatedFetchers = true;
      }
    }
    markFetchersDone(doneKeys);
    return updatedFetchers;
  }
  function abortStaleFetchLoads(landedId) {
    let yeetedKeys = [];
    for (let [key, id] of fetchReloadIds) {
      if (id < landedId) {
        let fetcher = state.fetchers.get(key);
        invariant(fetcher, "Expected fetcher: " + key);
        if (fetcher.state === "loading") {
          abortFetcher(key);
          fetchReloadIds.delete(key);
          yeetedKeys.push(key);
        }
      }
    }
    markFetchersDone(yeetedKeys);
    return yeetedKeys.length > 0;
  }
  function getBlocker(key, fn) {
    let blocker = state.blockers.get(key) || IDLE_BLOCKER;
    if (blockerFunctions.get(key) !== fn) {
      blockerFunctions.set(key, fn);
    }
    return blocker;
  }
  function deleteBlocker(key) {
    state.blockers.delete(key);
    blockerFunctions.delete(key);
  }
  // Utility function to update blockers, ensuring valid state transitions
  function updateBlocker(key, newBlocker) {
    let blocker = state.blockers.get(key) || IDLE_BLOCKER;
    // Poor mans state machine :)
    // https://mermaid.live/edit#pako:eNqVkc9OwzAMxl8l8nnjAYrEtDIOHEBIgwvKJTReGy3_lDpIqO27k6awMG0XcrLlnz87nwdonESogKXXBuE79rq75XZO3-yHds0RJVuv70YrPlUrCEe2HfrORS3rubqZfuhtpg5C9wk5tZ4VKcRUq88q9Z8RS0-48cE1iHJkL0ugbHuFLus9L6spZy8nX9MP2CNdomVaposqu3fGayT8T8-jJQwhepo_UtpgBQaDEUom04dZhAN1aJBDlUKJBxE1ceB2Smj0Mln-IBW5AFU2dwUiktt_2Qaq2dBfaKdEup85UV7Yd-dKjlnkabl2Pvr0DTkTreM
    invariant(blocker.state === "unblocked" && newBlocker.state === "blocked" || blocker.state === "blocked" && newBlocker.state === "blocked" || blocker.state === "blocked" && newBlocker.state === "proceeding" || blocker.state === "blocked" && newBlocker.state === "unblocked" || blocker.state === "proceeding" && newBlocker.state === "unblocked", "Invalid blocker state transition: " + blocker.state + " -> " + newBlocker.state);
    let blockers = new Map(state.blockers);
    blockers.set(key, newBlocker);
    updateState({
      blockers
    });
  }
  function shouldBlockNavigation(_ref2) {
    let {
      currentLocation,
      nextLocation,
      historyAction
    } = _ref2;
    if (blockerFunctions.size === 0) {
      return;
    }
    // We ony support a single active blocker at the moment since we don't have
    // any compelling use cases for multi-blocker yet
    if (blockerFunctions.size > 1) {
      warning(false, "A router only supports one blocker at a time");
    }
    let entries = Array.from(blockerFunctions.entries());
    let [blockerKey, blockerFunction] = entries[entries.length - 1];
    let blocker = state.blockers.get(blockerKey);
    if (blocker && blocker.state === "proceeding") {
      // If the blocker is currently proceeding, we don't need to re-check
      // it and can let this navigation continue
      return;
    }
    // At this point, we know we're unblocked/blocked so we need to check the
    // user-provided blocker function
    if (blockerFunction({
      currentLocation,
      nextLocation,
      historyAction
    })) {
      return blockerKey;
    }
  }
  function handleNavigational404(pathname) {
    let error = getInternalRouterError(404, {
      pathname
    });
    let routesToUse = inFlightDataRoutes || dataRoutes;
    let {
      matches,
      route
    } = getShortCircuitMatches(routesToUse);
    // Cancel all pending deferred on 404s since we don't keep any routes
    cancelActiveDeferreds();
    return {
      notFoundMatches: matches,
      route,
      error
    };
  }
  function cancelActiveDeferreds(predicate) {
    let cancelledRouteIds = [];
    activeDeferreds.forEach((dfd, routeId) => {
      if (!predicate || predicate(routeId)) {
        // Cancel the deferred - but do not remove from activeDeferreds here -
        // we rely on the subscribers to do that so our tests can assert proper
        // cleanup via _internalActiveDeferreds
        dfd.cancel();
        cancelledRouteIds.push(routeId);
        activeDeferreds.delete(routeId);
      }
    });
    return cancelledRouteIds;
  }
  // Opt in to capturing and reporting scroll positions during navigations,
  // used by the <ScrollRestoration> component
  function enableScrollRestoration(positions, getPosition, getKey) {
    savedScrollPositions = positions;
    getScrollPosition = getPosition;
    getScrollRestorationKey = getKey || null;
    // Perform initial hydration scroll restoration, since we miss the boat on
    // the initial updateState() because we've not yet rendered <ScrollRestoration/>
    // and therefore have no savedScrollPositions available
    if (!initialScrollRestored && state.navigation === IDLE_NAVIGATION) {
      initialScrollRestored = true;
      let y = getSavedScrollPosition(state.location, state.matches);
      if (y != null) {
        updateState({
          restoreScrollPosition: y
        });
      }
    }
    return () => {
      savedScrollPositions = null;
      getScrollPosition = null;
      getScrollRestorationKey = null;
    };
  }
  function getScrollKey(location, matches) {
    if (getScrollRestorationKey) {
      let key = getScrollRestorationKey(location, matches.map(m => convertRouteMatchToUiMatch(m, state.loaderData)));
      return key || location.key;
    }
    return location.key;
  }
  function saveScrollPosition(location, matches) {
    if (savedScrollPositions && getScrollPosition) {
      let key = getScrollKey(location, matches);
      savedScrollPositions[key] = getScrollPosition();
    }
  }
  function getSavedScrollPosition(location, matches) {
    if (savedScrollPositions) {
      let key = getScrollKey(location, matches);
      let y = savedScrollPositions[key];
      if (typeof y === "number") {
        return y;
      }
    }
    return null;
  }
  function checkFogOfWar(matches, routesToUse, pathname) {
    if (patchRoutesOnNavigationImpl) {
      if (!matches) {
        let fogMatches = matchRoutesImpl(routesToUse, pathname, basename, true);
        return {
          active: true,
          matches: fogMatches || []
        };
      } else {
        if (Object.keys(matches[0].params).length > 0) {
          // If we matched a dynamic param or a splat, it might only be because
          // we haven't yet discovered other routes that would match with a
          // higher score.  Call patchRoutesOnNavigation just to be sure
          let partialMatches = matchRoutesImpl(routesToUse, pathname, basename, true);
          return {
            active: true,
            matches: partialMatches
          };
        }
      }
    }
    return {
      active: false,
      matches: null
    };
  }
  async function discoverRoutes(matches, pathname, signal, fetcherKey) {
    if (!patchRoutesOnNavigationImpl) {
      return {
        type: "success",
        matches
      };
    }
    let partialMatches = matches;
    while (true) {
      let isNonHMR = inFlightDataRoutes == null;
      let routesToUse = inFlightDataRoutes || dataRoutes;
      let localManifest = manifest;
      try {
        await patchRoutesOnNavigationImpl({
          signal,
          path: pathname,
          matches: partialMatches,
          fetcherKey,
          patch: (routeId, children) => {
            if (signal.aborted) return;
            patchRoutesImpl(routeId, children, routesToUse, localManifest, mapRouteProperties);
          }
        });
      } catch (e) {
        return {
          type: "error",
          error: e,
          partialMatches
        };
      } finally {
        // If we are not in the middle of an HMR revalidation and we changed the
        // routes, provide a new identity so when we `updateState` at the end of
        // this navigation/fetch `router.routes` will be a new identity and
        // trigger a re-run of memoized `router.routes` dependencies.
        // HMR will already update the identity and reflow when it lands
        // `inFlightDataRoutes` in `completeNavigation`
        if (isNonHMR && !signal.aborted) {
          dataRoutes = [...dataRoutes];
        }
      }
      if (signal.aborted) {
        return {
          type: "aborted"
        };
      }
      let newMatches = matchRoutes(routesToUse, pathname, basename);
      if (newMatches) {
        return {
          type: "success",
          matches: newMatches
        };
      }
      let newPartialMatches = matchRoutesImpl(routesToUse, pathname, basename, true);
      // Avoid loops if the second pass results in the same partial matches
      if (!newPartialMatches || partialMatches.length === newPartialMatches.length && partialMatches.every((m, i) => m.route.id === newPartialMatches[i].route.id)) {
        return {
          type: "success",
          matches: null
        };
      }
      partialMatches = newPartialMatches;
    }
  }
  function _internalSetRoutes(newRoutes) {
    manifest = {};
    inFlightDataRoutes = convertRoutesToDataRoutes(newRoutes, mapRouteProperties, undefined, manifest);
  }
  function patchRoutes(routeId, children) {
    let isNonHMR = inFlightDataRoutes == null;
    let routesToUse = inFlightDataRoutes || dataRoutes;
    patchRoutesImpl(routeId, children, routesToUse, manifest, mapRouteProperties);
    // If we are not in the middle of an HMR revalidation and we changed the
    // routes, provide a new identity and trigger a reflow via `updateState`
    // to re-run memoized `router.routes` dependencies.
    // HMR will already update the identity and reflow when it lands
    // `inFlightDataRoutes` in `completeNavigation`
    if (isNonHMR) {
      dataRoutes = [...dataRoutes];
      updateState({});
    }
  }
  router = {
    get basename() {
      return basename;
    },
    get future() {
      return future;
    },
    get state() {
      return state;
    },
    get routes() {
      return dataRoutes;
    },
    get window() {
      return routerWindow;
    },
    initialize,
    subscribe,
    enableScrollRestoration,
    navigate,
    fetch,
    revalidate,
    // Passthrough to history-aware createHref used by useHref so we get proper
    // hash-aware URLs in DOM paths
    createHref: to => init.history.createHref(to),
    encodeLocation: to => init.history.encodeLocation(to),
    getFetcher,
    deleteFetcher: deleteFetcherAndUpdateState,
    dispose,
    getBlocker,
    deleteBlocker,
    patchRoutes,
    _internalFetchControllers: fetchControllers,
    _internalActiveDeferreds: activeDeferreds,
    // TODO: Remove setRoutes, it's temporary to avoid dealing with
    // updating the tree while validating the update algorithm.
    _internalSetRoutes
  };
  return router;
}
//#endregion
////////////////////////////////////////////////////////////////////////////////
//#region createStaticHandler
////////////////////////////////////////////////////////////////////////////////
const UNSAFE_DEFERRED_SYMBOL = Symbol("deferred");
function createStaticHandler(routes, opts) {
  invariant(routes.length > 0, "You must provide a non-empty routes array to createStaticHandler");
  let manifest = {};
  let basename = (opts ? opts.basename : null) || "/";
  let mapRouteProperties;
  if (opts != null && opts.mapRouteProperties) {
    mapRouteProperties = opts.mapRouteProperties;
  } else if (opts != null && opts.detectErrorBoundary) {
    // If they are still using the deprecated version, wrap it with the new API
    let detectErrorBoundary = opts.detectErrorBoundary;
    mapRouteProperties = route => ({
      hasErrorBoundary: detectErrorBoundary(route)
    });
  } else {
    mapRouteProperties = defaultMapRouteProperties;
  }
  // Config driven behavior flags
  let future = _extends({
    v7_relativeSplatPath: false,
    v7_throwAbortReason: false
  }, opts ? opts.future : null);
  let dataRoutes = convertRoutesToDataRoutes(routes, mapRouteProperties, undefined, manifest);
  /**
   * The query() method is intended for document requests, in which we want to
   * call an optional action and potentially multiple loaders for all nested
   * routes.  It returns a StaticHandlerContext object, which is very similar
   * to the router state (location, loaderData, actionData, errors, etc.) and
   * also adds SSR-specific information such as the statusCode and headers
   * from action/loaders Responses.
   *
   * It _should_ never throw and should report all errors through the
   * returned context.errors object, properly associating errors to their error
   * boundary.  Additionally, it tracks _deepestRenderedBoundaryId which can be
   * used to emulate React error boundaries during SSr by performing a second
   * pass only down to the boundaryId.
   *
   * The one exception where we do not return a StaticHandlerContext is when a
   * redirect response is returned or thrown from any action/loader.  We
   * propagate that out and return the raw Response so the HTTP server can
   * return it directly.
   *
   * - `opts.requestContext` is an optional server context that will be passed
   *   to actions/loaders in the `context` parameter
   * - `opts.skipLoaderErrorBubbling` is an optional parameter that will prevent
   *   the bubbling of errors which allows single-fetch-type implementations
   *   where the client will handle the bubbling and we may need to return data
   *   for the handling route
   */
  async function query(request, _temp3) {
    let {
      requestContext,
      skipLoaderErrorBubbling,
      dataStrategy
    } = _temp3 === void 0 ? {} : _temp3;
    let url = new URL(request.url);
    let method = request.method;
    let location = createLocation("", createPath(url), null, "default");
    let matches = matchRoutes(dataRoutes, location, basename);
    // SSR supports HEAD requests while SPA doesn't
    if (!isValidMethod(method) && method !== "HEAD") {
      let error = getInternalRouterError(405, {
        method
      });
      let {
        matches: methodNotAllowedMatches,
        route
      } = getShortCircuitMatches(dataRoutes);
      return {
        basename,
        location,
        matches: methodNotAllowedMatches,
        loaderData: {},
        actionData: null,
        errors: {
          [route.id]: error
        },
        statusCode: error.status,
        loaderHeaders: {},
        actionHeaders: {},
        activeDeferreds: null
      };
    } else if (!matches) {
      let error = getInternalRouterError(404, {
        pathname: location.pathname
      });
      let {
        matches: notFoundMatches,
        route
      } = getShortCircuitMatches(dataRoutes);
      return {
        basename,
        location,
        matches: notFoundMatches,
        loaderData: {},
        actionData: null,
        errors: {
          [route.id]: error
        },
        statusCode: error.status,
        loaderHeaders: {},
        actionHeaders: {},
        activeDeferreds: null
      };
    }
    let result = await queryImpl(request, location, matches, requestContext, dataStrategy || null, skipLoaderErrorBubbling === true, null);
    if (isResponse(result)) {
      return result;
    }
    // When returning StaticHandlerContext, we patch back in the location here
    // since we need it for React Context.  But this helps keep our submit and
    // loadRouteData operating on a Request instead of a Location
    return _extends({
      location,
      basename
    }, result);
  }
  /**
   * The queryRoute() method is intended for targeted route requests, either
   * for fetch ?_data requests or resource route requests.  In this case, we
   * are only ever calling a single action or loader, and we are returning the
   * returned value directly.  In most cases, this will be a Response returned
   * from the action/loader, but it may be a primitive or other value as well -
   * and in such cases the calling context should handle that accordingly.
   *
   * We do respect the throw/return differentiation, so if an action/loader
   * throws, then this method will throw the value.  This is important so we
   * can do proper boundary identification in Remix where a thrown Response
   * must go to the Catch Boundary but a returned Response is happy-path.
   *
   * One thing to note is that any Router-initiated Errors that make sense
   * to associate with a status code will be thrown as an ErrorResponse
   * instance which include the raw Error, such that the calling context can
   * serialize the error as they see fit while including the proper response
   * code.  Examples here are 404 and 405 errors that occur prior to reaching
   * any user-defined loaders.
   *
   * - `opts.routeId` allows you to specify the specific route handler to call.
   *   If not provided the handler will determine the proper route by matching
   *   against `request.url`
   * - `opts.requestContext` is an optional server context that will be passed
   *    to actions/loaders in the `context` parameter
   */
  async function queryRoute(request, _temp4) {
    let {
      routeId,
      requestContext,
      dataStrategy
    } = _temp4 === void 0 ? {} : _temp4;
    let url = new URL(request.url);
    let method = request.method;
    let location = createLocation("", createPath(url), null, "default");
    let matches = matchRoutes(dataRoutes, location, basename);
    // SSR supports HEAD requests while SPA doesn't
    if (!isValidMethod(method) && method !== "HEAD" && method !== "OPTIONS") {
      throw getInternalRouterError(405, {
        method
      });
    } else if (!matches) {
      throw getInternalRouterError(404, {
        pathname: location.pathname
      });
    }
    let match = routeId ? matches.find(m => m.route.id === routeId) : getTargetMatch(matches, location);
    if (routeId && !match) {
      throw getInternalRouterError(403, {
        pathname: location.pathname,
        routeId
      });
    } else if (!match) {
      // This should never hit I don't think?
      throw getInternalRouterError(404, {
        pathname: location.pathname
      });
    }
    let result = await queryImpl(request, location, matches, requestContext, dataStrategy || null, false, match);
    if (isResponse(result)) {
      return result;
    }
    let error = result.errors ? Object.values(result.errors)[0] : undefined;
    if (error !== undefined) {
      // If we got back result.errors, that means the loader/action threw
      // _something_ that wasn't a Response, but it's not guaranteed/required
      // to be an `instanceof Error` either, so we have to use throw here to
      // preserve the "error" state outside of queryImpl.
      throw error;
    }
    // Pick off the right state value to return
    if (result.actionData) {
      return Object.values(result.actionData)[0];
    }
    if (result.loaderData) {
      var _result$activeDeferre;
      let data = Object.values(result.loaderData)[0];
      if ((_result$activeDeferre = result.activeDeferreds) != null && _result$activeDeferre[match.route.id]) {
        data[UNSAFE_DEFERRED_SYMBOL] = result.activeDeferreds[match.route.id];
      }
      return data;
    }
    return undefined;
  }
  async function queryImpl(request, location, matches, requestContext, dataStrategy, skipLoaderErrorBubbling, routeMatch) {
    invariant(request.signal, "query()/queryRoute() requests must contain an AbortController signal");
    try {
      if (isMutationMethod(request.method.toLowerCase())) {
        let result = await submit(request, matches, routeMatch || getTargetMatch(matches, location), requestContext, dataStrategy, skipLoaderErrorBubbling, routeMatch != null);
        return result;
      }
      let result = await loadRouteData(request, matches, requestContext, dataStrategy, skipLoaderErrorBubbling, routeMatch);
      return isResponse(result) ? result : _extends({}, result, {
        actionData: null,
        actionHeaders: {}
      });
    } catch (e) {
      // If the user threw/returned a Response in callLoaderOrAction for a
      // `queryRoute` call, we throw the `DataStrategyResult` to bail out early
      // and then return or throw the raw Response here accordingly
      if (isDataStrategyResult(e) && isResponse(e.result)) {
        if (e.type === ResultType.error) {
          throw e.result;
        }
        return e.result;
      }
      // Redirects are always returned since they don't propagate to catch
      // boundaries
      if (isRedirectResponse(e)) {
        return e;
      }
      throw e;
    }
  }
  async function submit(request, matches, actionMatch, requestContext, dataStrategy, skipLoaderErrorBubbling, isRouteRequest) {
    let result;
    if (!actionMatch.route.action && !actionMatch.route.lazy) {
      let error = getInternalRouterError(405, {
        method: request.method,
        pathname: new URL(request.url).pathname,
        routeId: actionMatch.route.id
      });
      if (isRouteRequest) {
        throw error;
      }
      result = {
        type: ResultType.error,
        error
      };
    } else {
      let results = await callDataStrategy("action", request, [actionMatch], matches, isRouteRequest, requestContext, dataStrategy);
      result = results[actionMatch.route.id];
      if (request.signal.aborted) {
        throwStaticHandlerAbortedError(request, isRouteRequest, future);
      }
    }
    if (isRedirectResult(result)) {
      // Uhhhh - this should never happen, we should always throw these from
      // callLoaderOrAction, but the type narrowing here keeps TS happy and we
      // can get back on the "throw all redirect responses" train here should
      // this ever happen :/
      throw new Response(null, {
        status: result.response.status,
        headers: {
          Location: result.response.headers.get("Location")
        }
      });
    }
    if (isDeferredResult(result)) {
      let error = getInternalRouterError(400, {
        type: "defer-action"
      });
      if (isRouteRequest) {
        throw error;
      }
      result = {
        type: ResultType.error,
        error
      };
    }
    if (isRouteRequest) {
      // Note: This should only be non-Response values if we get here, since
      // isRouteRequest should throw any Response received in callLoaderOrAction
      if (isErrorResult(result)) {
        throw result.error;
      }
      return {
        matches: [actionMatch],
        loaderData: {},
        actionData: {
          [actionMatch.route.id]: result.data
        },
        errors: null,
        // Note: statusCode + headers are unused here since queryRoute will
        // return the raw Response or value
        statusCode: 200,
        loaderHeaders: {},
        actionHeaders: {},
        activeDeferreds: null
      };
    }
    // Create a GET request for the loaders
    let loaderRequest = new Request(request.url, {
      headers: request.headers,
      redirect: request.redirect,
      signal: request.signal
    });
    if (isErrorResult(result)) {
      // Store off the pending error - we use it to determine which loaders
      // to call and will commit it when we complete the navigation
      let boundaryMatch = skipLoaderErrorBubbling ? actionMatch : findNearestBoundary(matches, actionMatch.route.id);
      let context = await loadRouteData(loaderRequest, matches, requestContext, dataStrategy, skipLoaderErrorBubbling, null, [boundaryMatch.route.id, result]);
      // action status codes take precedence over loader status codes
      return _extends({}, context, {
        statusCode: isRouteErrorResponse(result.error) ? result.error.status : result.statusCode != null ? result.statusCode : 500,
        actionData: null,
        actionHeaders: _extends({}, result.headers ? {
          [actionMatch.route.id]: result.headers
        } : {})
      });
    }
    let context = await loadRouteData(loaderRequest, matches, requestContext, dataStrategy, skipLoaderErrorBubbling, null);
    return _extends({}, context, {
      actionData: {
        [actionMatch.route.id]: result.data
      }
    }, result.statusCode ? {
      statusCode: result.statusCode
    } : {}, {
      actionHeaders: result.headers ? {
        [actionMatch.route.id]: result.headers
      } : {}
    });
  }
  async function loadRouteData(request, matches, requestContext, dataStrategy, skipLoaderErrorBubbling, routeMatch, pendingActionResult) {
    let isRouteRequest = routeMatch != null;
    // Short circuit if we have no loaders to run (queryRoute())
    if (isRouteRequest && !(routeMatch != null && routeMatch.route.loader) && !(routeMatch != null && routeMatch.route.lazy)) {
      throw getInternalRouterError(400, {
        method: request.method,
        pathname: new URL(request.url).pathname,
        routeId: routeMatch == null ? void 0 : routeMatch.route.id
      });
    }
    let requestMatches = routeMatch ? [routeMatch] : pendingActionResult && isErrorResult(pendingActionResult[1]) ? getLoaderMatchesUntilBoundary(matches, pendingActionResult[0]) : matches;
    let matchesToLoad = requestMatches.filter(m => m.route.loader || m.route.lazy);
    // Short circuit if we have no loaders to run (query())
    if (matchesToLoad.length === 0) {
      return {
        matches,
        // Add a null for all matched routes for proper revalidation on the client
        loaderData: matches.reduce((acc, m) => Object.assign(acc, {
          [m.route.id]: null
        }), {}),
        errors: pendingActionResult && isErrorResult(pendingActionResult[1]) ? {
          [pendingActionResult[0]]: pendingActionResult[1].error
        } : null,
        statusCode: 200,
        loaderHeaders: {},
        activeDeferreds: null
      };
    }
    let results = await callDataStrategy("loader", request, matchesToLoad, matches, isRouteRequest, requestContext, dataStrategy);
    if (request.signal.aborted) {
      throwStaticHandlerAbortedError(request, isRouteRequest, future);
    }
    // Process and commit output from loaders
    let activeDeferreds = new Map();
    let context = processRouteLoaderData(matches, results, pendingActionResult, activeDeferreds, skipLoaderErrorBubbling);
    // Add a null for any non-loader matches for proper revalidation on the client
    let executedLoaders = new Set(matchesToLoad.map(match => match.route.id));
    matches.forEach(match => {
      if (!executedLoaders.has(match.route.id)) {
        context.loaderData[match.route.id] = null;
      }
    });
    return _extends({}, context, {
      matches,
      activeDeferreds: activeDeferreds.size > 0 ? Object.fromEntries(activeDeferreds.entries()) : null
    });
  }
  // Utility wrapper for calling dataStrategy server-side without having to
  // pass around the manifest, mapRouteProperties, etc.
  async function callDataStrategy(type, request, matchesToLoad, matches, isRouteRequest, requestContext, dataStrategy) {
    let results = await callDataStrategyImpl(dataStrategy || defaultDataStrategy, type, null, request, matchesToLoad, matches, null, manifest, mapRouteProperties, requestContext);
    let dataResults = {};
    await Promise.all(matches.map(async match => {
      if (!(match.route.id in results)) {
        return;
      }
      let result = results[match.route.id];
      if (isRedirectDataStrategyResultResult(result)) {
        let response = result.result;
        // Throw redirects and let the server handle them with an HTTP redirect
        throw normalizeRelativeRoutingRedirectResponse(response, request, match.route.id, matches, basename, future.v7_relativeSplatPath);
      }
      if (isResponse(result.result) && isRouteRequest) {
        // For SSR single-route requests, we want to hand Responses back
        // directly without unwrapping
        throw result;
      }
      dataResults[match.route.id] = await convertDataStrategyResultToDataResult(result);
    }));
    return dataResults;
  }
  return {
    dataRoutes,
    query,
    queryRoute
  };
}
//#endregion
////////////////////////////////////////////////////////////////////////////////
//#region Helpers
////////////////////////////////////////////////////////////////////////////////
/**
 * Given an existing StaticHandlerContext and an error thrown at render time,
 * provide an updated StaticHandlerContext suitable for a second SSR render
 */
function getStaticContextFromError(routes, context, error) {
  let newContext = _extends({}, context, {
    statusCode: isRouteErrorResponse(error) ? error.status : 500,
    errors: {
      [context._deepestRenderedBoundaryId || routes[0].id]: error
    }
  });
  return newContext;
}
function throwStaticHandlerAbortedError(request, isRouteRequest, future) {
  if (future.v7_throwAbortReason && request.signal.reason !== undefined) {
    throw request.signal.reason;
  }
  let method = isRouteRequest ? "queryRoute" : "query";
  throw new Error(method + "() call aborted: " + request.method + " " + request.url);
}
function isSubmissionNavigation(opts) {
  return opts != null && ("formData" in opts && opts.formData != null || "body" in opts && opts.body !== undefined);
}
function normalizeTo(location, matches, basename, prependBasename, to, v7_relativeSplatPath, fromRouteId, relative) {
  let contextualMatches;
  let activeRouteMatch;
  if (fromRouteId) {
    // Grab matches up to the calling route so our route-relative logic is
    // relative to the correct source route
    contextualMatches = [];
    for (let match of matches) {
      contextualMatches.push(match);
      if (match.route.id === fromRouteId) {
        activeRouteMatch = match;
        break;
      }
    }
  } else {
    contextualMatches = matches;
    activeRouteMatch = matches[matches.length - 1];
  }
  // Resolve the relative path
  let path = resolveTo(to ? to : ".", getResolveToMatches(contextualMatches, v7_relativeSplatPath), stripBasename(location.pathname, basename) || location.pathname, relative === "path");
  // When `to` is not specified we inherit search/hash from the current
  // location, unlike when to="." and we just inherit the path.
  // See https://github.com/remix-run/remix/issues/927
  if (to == null) {
    path.search = location.search;
    path.hash = location.hash;
  }
  // Account for `?index` params when routing to the current location
  if ((to == null || to === "" || to === ".") && activeRouteMatch) {
    let nakedIndex = hasNakedIndexQuery(path.search);
    if (activeRouteMatch.route.index && !nakedIndex) {
      // Add one when we're targeting an index route
      path.search = path.search ? path.search.replace(/^\?/, "?index&") : "?index";
    } else if (!activeRouteMatch.route.index && nakedIndex) {
      // Remove existing ones when we're not
      let params = new URLSearchParams(path.search);
      let indexValues = params.getAll("index");
      params.delete("index");
      indexValues.filter(v => v).forEach(v => params.append("index", v));
      let qs = params.toString();
      path.search = qs ? "?" + qs : "";
    }
  }
  // If we're operating within a basename, prepend it to the pathname.  If
  // this is a root navigation, then just use the raw basename which allows
  // the basename to have full control over the presence of a trailing slash
  // on root actions
  if (prependBasename && basename !== "/") {
    path.pathname = path.pathname === "/" ? basename : joinPaths([basename, path.pathname]);
  }
  return createPath(path);
}
// Normalize navigation options by converting formMethod=GET formData objects to
// URLSearchParams so they behave identically to links with query params
function normalizeNavigateOptions(normalizeFormMethod, isFetcher, path, opts) {
  // Return location verbatim on non-submission navigations
  if (!opts || !isSubmissionNavigation(opts)) {
    return {
      path
    };
  }
  if (opts.formMethod && !isValidMethod(opts.formMethod)) {
    return {
      path,
      error: getInternalRouterError(405, {
        method: opts.formMethod
      })
    };
  }
  let getInvalidBodyError = () => ({
    path,
    error: getInternalRouterError(400, {
      type: "invalid-body"
    })
  });
  // Create a Submission on non-GET navigations
  let rawFormMethod = opts.formMethod || "get";
  let formMethod = normalizeFormMethod ? rawFormMethod.toUpperCase() : rawFormMethod.toLowerCase();
  let formAction = stripHashFromPath(path);
  if (opts.body !== undefined) {
    if (opts.formEncType === "text/plain") {
      // text only support POST/PUT/PATCH/DELETE submissions
      if (!isMutationMethod(formMethod)) {
        return getInvalidBodyError();
      }
      let text = typeof opts.body === "string" ? opts.body : opts.body instanceof FormData || opts.body instanceof URLSearchParams ?
      // https://html.spec.whatwg.org/multipage/form-control-infrastructure.html#plain-text-form-data
      Array.from(opts.body.entries()).reduce((acc, _ref3) => {
        let [name, value] = _ref3;
        return "" + acc + name + "=" + value + "\n";
      }, "") : String(opts.body);
      return {
        path,
        submission: {
          formMethod,
          formAction,
          formEncType: opts.formEncType,
          formData: undefined,
          json: undefined,
          text
        }
      };
    } else if (opts.formEncType === "application/json") {
      // json only supports POST/PUT/PATCH/DELETE submissions
      if (!isMutationMethod(formMethod)) {
        return getInvalidBodyError();
      }
      try {
        let json = typeof opts.body === "string" ? JSON.parse(opts.body) : opts.body;
        return {
          path,
          submission: {
            formMethod,
            formAction,
            formEncType: opts.formEncType,
            formData: undefined,
            json,
            text: undefined
          }
        };
      } catch (e) {
        return getInvalidBodyError();
      }
    }
  }
  invariant(typeof FormData === "function", "FormData is not available in this environment");
  let searchParams;
  let formData;
  if (opts.formData) {
    searchParams = convertFormDataToSearchParams(opts.formData);
    formData = opts.formData;
  } else if (opts.body instanceof FormData) {
    searchParams = convertFormDataToSearchParams(opts.body);
    formData = opts.body;
  } else if (opts.body instanceof URLSearchParams) {
    searchParams = opts.body;
    formData = convertSearchParamsToFormData(searchParams);
  } else if (opts.body == null) {
    searchParams = new URLSearchParams();
    formData = new FormData();
  } else {
    try {
      searchParams = new URLSearchParams(opts.body);
      formData = convertSearchParamsToFormData(searchParams);
    } catch (e) {
      return getInvalidBodyError();
    }
  }
  let submission = {
    formMethod,
    formAction,
    formEncType: opts && opts.formEncType || "application/x-www-form-urlencoded",
    formData,
    json: undefined,
    text: undefined
  };
  if (isMutationMethod(submission.formMethod)) {
    return {
      path,
      submission
    };
  }
  // Flatten submission onto URLSearchParams for GET submissions
  let parsedPath = parsePath(path);
  // On GET navigation submissions we can drop the ?index param from the
  // resulting location since all loaders will run.  But fetcher GET submissions
  // only run a single loader so we need to preserve any incoming ?index params
  if (isFetcher && parsedPath.search && hasNakedIndexQuery(parsedPath.search)) {
    searchParams.append("index", "");
  }
  parsedPath.search = "?" + searchParams;
  return {
    path: createPath(parsedPath),
    submission
  };
}
// Filter out all routes at/below any caught error as they aren't going to
// render so we don't need to load them
function getLoaderMatchesUntilBoundary(matches, boundaryId, includeBoundary) {
  if (includeBoundary === void 0) {
    includeBoundary = false;
  }
  let index = matches.findIndex(m => m.route.id === boundaryId);
  if (index >= 0) {
    return matches.slice(0, includeBoundary ? index + 1 : index);
  }
  return matches;
}
function getMatchesToLoad(history, state, matches, submission, location, initialHydration, skipActionErrorRevalidation, isRevalidationRequired, cancelledDeferredRoutes, cancelledFetcherLoads, deletedFetchers, fetchLoadMatches, fetchRedirectIds, routesToUse, basename, pendingActionResult) {
  let actionResult = pendingActionResult ? isErrorResult(pendingActionResult[1]) ? pendingActionResult[1].error : pendingActionResult[1].data : undefined;
  let currentUrl = history.createURL(state.location);
  let nextUrl = history.createURL(location);
  // Pick navigation matches that are net-new or qualify for revalidation
  let boundaryMatches = matches;
  if (initialHydration && state.errors) {
    // On initial hydration, only consider matches up to _and including_ the boundary.
    // This is inclusive to handle cases where a server loader ran successfully,
    // a child server loader bubbled up to this route, but this route has
    // `clientLoader.hydrate` so we want to still run the `clientLoader` so that
    // we have a complete version of `loaderData`
    boundaryMatches = getLoaderMatchesUntilBoundary(matches, Object.keys(state.errors)[0], true);
  } else if (pendingActionResult && isErrorResult(pendingActionResult[1])) {
    // If an action threw an error, we call loaders up to, but not including the
    // boundary
    boundaryMatches = getLoaderMatchesUntilBoundary(matches, pendingActionResult[0]);
  }
  // Don't revalidate loaders by default after action 4xx/5xx responses
  // when the flag is enabled.  They can still opt-into revalidation via
  // `shouldRevalidate` via `actionResult`
  let actionStatus = pendingActionResult ? pendingActionResult[1].statusCode : undefined;
  let shouldSkipRevalidation = skipActionErrorRevalidation && actionStatus && actionStatus >= 400;
  let navigationMatches = boundaryMatches.filter((match, index) => {
    let {
      route
    } = match;
    if (route.lazy) {
      // We haven't loaded this route yet so we don't know if it's got a loader!
      return true;
    }
    if (route.loader == null) {
      return false;
    }
    if (initialHydration) {
      return shouldLoadRouteOnHydration(route, state.loaderData, state.errors);
    }
    // Always call the loader on new route instances and pending defer cancellations
    if (isNewLoader(state.loaderData, state.matches[index], match) || cancelledDeferredRoutes.some(id => id === match.route.id)) {
      return true;
    }
    // This is the default implementation for when we revalidate.  If the route
    // provides it's own implementation, then we give them full control but
    // provide this value so they can leverage it if needed after they check
    // their own specific use cases
    let currentRouteMatch = state.matches[index];
    let nextRouteMatch = match;
    return shouldRevalidateLoader(match, _extends({
      currentUrl,
      currentParams: currentRouteMatch.params,
      nextUrl,
      nextParams: nextRouteMatch.params
    }, submission, {
      actionResult,
      actionStatus,
      defaultShouldRevalidate: shouldSkipRevalidation ? false :
      // Forced revalidation due to submission, useRevalidator, or X-Remix-Revalidate
      isRevalidationRequired || currentUrl.pathname + currentUrl.search === nextUrl.pathname + nextUrl.search ||
      // Search params affect all loaders
      currentUrl.search !== nextUrl.search || isNewRouteInstance(currentRouteMatch, nextRouteMatch)
    }));
  });
  // Pick fetcher.loads that need to be revalidated
  let revalidatingFetchers = [];
  fetchLoadMatches.forEach((f, key) => {
    // Don't revalidate:
    //  - on initial hydration (shouldn't be any fetchers then anyway)
    //  - if fetcher won't be present in the subsequent render
    //    - no longer matches the URL (v7_fetcherPersist=false)
    //    - was unmounted but persisted due to v7_fetcherPersist=true
    if (initialHydration || !matches.some(m => m.route.id === f.routeId) || deletedFetchers.has(key)) {
      return;
    }
    let fetcherMatches = matchRoutes(routesToUse, f.path, basename);
    // If the fetcher path no longer matches, push it in with null matches so
    // we can trigger a 404 in callLoadersAndMaybeResolveData.  Note this is
    // currently only a use-case for Remix HMR where the route tree can change
    // at runtime and remove a route previously loaded via a fetcher
    if (!fetcherMatches) {
      revalidatingFetchers.push({
        key,
        routeId: f.routeId,
        path: f.path,
        matches: null,
        match: null,
        controller: null
      });
      return;
    }
    // Revalidating fetchers are decoupled from the route matches since they
    // load from a static href.  They revalidate based on explicit revalidation
    // (submission, useRevalidator, or X-Remix-Revalidate)
    let fetcher = state.fetchers.get(key);
    let fetcherMatch = getTargetMatch(fetcherMatches, f.path);
    let shouldRevalidate = false;
    if (fetchRedirectIds.has(key)) {
      // Never trigger a revalidation of an actively redirecting fetcher
      shouldRevalidate = false;
    } else if (cancelledFetcherLoads.has(key)) {
      // Always mark for revalidation if the fetcher was cancelled
      cancelledFetcherLoads.delete(key);
      shouldRevalidate = true;
    } else if (fetcher && fetcher.state !== "idle" && fetcher.data === undefined) {
      // If the fetcher hasn't ever completed loading yet, then this isn't a
      // revalidation, it would just be a brand new load if an explicit
      // revalidation is required
      shouldRevalidate = isRevalidationRequired;
    } else {
      // Otherwise fall back on any user-defined shouldRevalidate, defaulting
      // to explicit revalidations only
      shouldRevalidate = shouldRevalidateLoader(fetcherMatch, _extends({
        currentUrl,
        currentParams: state.matches[state.matches.length - 1].params,
        nextUrl,
        nextParams: matches[matches.length - 1].params
      }, submission, {
        actionResult,
        actionStatus,
        defaultShouldRevalidate: shouldSkipRevalidation ? false : isRevalidationRequired
      }));
    }
    if (shouldRevalidate) {
      revalidatingFetchers.push({
        key,
        routeId: f.routeId,
        path: f.path,
        matches: fetcherMatches,
        match: fetcherMatch,
        controller: new AbortController()
      });
    }
  });
  return [navigationMatches, revalidatingFetchers];
}
function shouldLoadRouteOnHydration(route, loaderData, errors) {
  // We dunno if we have a loader - gotta find out!
  if (route.lazy) {
    return true;
  }
  // No loader, nothing to initialize
  if (!route.loader) {
    return false;
  }
  let hasData = loaderData != null && loaderData[route.id] !== undefined;
  let hasError = errors != null && errors[route.id] !== undefined;
  // Don't run if we error'd during SSR
  if (!hasData && hasError) {
    return false;
  }
  // Explicitly opting-in to running on hydration
  if (typeof route.loader === "function" && route.loader.hydrate === true) {
    return true;
  }
  // Otherwise, run if we're not yet initialized with anything
  return !hasData && !hasError;
}
function isNewLoader(currentLoaderData, currentMatch, match) {
  let isNew =
  // [a] -> [a, b]
  !currentMatch ||
  // [a, b] -> [a, c]
  match.route.id !== currentMatch.route.id;
  // Handle the case that we don't have data for a re-used route, potentially
  // from a prior error or from a cancelled pending deferred
  let isMissingData = currentLoaderData[match.route.id] === undefined;
  // Always load if this is a net-new route or we don't yet have data
  return isNew || isMissingData;
}
function isNewRouteInstance(currentMatch, match) {
  let currentPath = currentMatch.route.path;
  return (
    // param change for this match, /users/123 -> /users/456
    currentMatch.pathname !== match.pathname ||
    // splat param changed, which is not present in match.path
    // e.g. /files/images/avatar.jpg -> files/finances.xls
    currentPath != null && currentPath.endsWith("*") && currentMatch.params["*"] !== match.params["*"]
  );
}
function shouldRevalidateLoader(loaderMatch, arg) {
  if (loaderMatch.route.shouldRevalidate) {
    let routeChoice = loaderMatch.route.shouldRevalidate(arg);
    if (typeof routeChoice === "boolean") {
      return routeChoice;
    }
  }
  return arg.defaultShouldRevalidate;
}
function patchRoutesImpl(routeId, children, routesToUse, manifest, mapRouteProperties) {
  var _childrenToPatch;
  let childrenToPatch;
  if (routeId) {
    let route = manifest[routeId];
    invariant(route, "No route found to patch children into: routeId = " + routeId);
    if (!route.children) {
      route.children = [];
    }
    childrenToPatch = route.children;
  } else {
    childrenToPatch = routesToUse;
  }
  // Don't patch in routes we already know about so that `patch` is idempotent
  // to simplify user-land code. This is useful because we re-call the
  // `patchRoutesOnNavigation` function for matched routes with params.
  let uniqueChildren = children.filter(newRoute => !childrenToPatch.some(existingRoute => isSameRoute(newRoute, existingRoute)));
  let newRoutes = convertRoutesToDataRoutes(uniqueChildren, mapRouteProperties, [routeId || "_", "patch", String(((_childrenToPatch = childrenToPatch) == null ? void 0 : _childrenToPatch.length) || "0")], manifest);
  childrenToPatch.push(...newRoutes);
}
function isSameRoute(newRoute, existingRoute) {
  // Most optimal check is by id
  if ("id" in newRoute && "id" in existingRoute && newRoute.id === existingRoute.id) {
    return true;
  }
  // Second is by pathing differences
  if (!(newRoute.index === existingRoute.index && newRoute.path === existingRoute.path && newRoute.caseSensitive === existingRoute.caseSensitive)) {
    return false;
  }
  // Pathless layout routes are trickier since we need to check children.
  // If they have no children then they're the same as far as we can tell
  if ((!newRoute.children || newRoute.children.length === 0) && (!existingRoute.children || existingRoute.children.length === 0)) {
    return true;
  }
  // Otherwise, we look to see if every child in the new route is already
  // represented in the existing route's children
  return newRoute.children.every((aChild, i) => {
    var _existingRoute$childr;
    return (_existingRoute$childr = existingRoute.children) == null ? void 0 : _existingRoute$childr.some(bChild => isSameRoute(aChild, bChild));
  });
}
/**
 * Execute route.lazy() methods to lazily load route modules (loader, action,
 * shouldRevalidate) and update the routeManifest in place which shares objects
 * with dataRoutes so those get updated as well.
 */
async function loadLazyRouteModule(route, mapRouteProperties, manifest) {
  if (!route.lazy) {
    return;
  }
  let lazyRoute = await route.lazy();
  // If the lazy route function was executed and removed by another parallel
  // call then we can return - first lazy() to finish wins because the return
  // value of lazy is expected to be static
  if (!route.lazy) {
    return;
  }
  let routeToUpdate = manifest[route.id];
  invariant(routeToUpdate, "No route found in manifest");
  // Update the route in place.  This should be safe because there's no way
  // we could yet be sitting on this route as we can't get there without
  // resolving lazy() first.
  //
  // This is different than the HMR "update" use-case where we may actively be
  // on the route being updated.  The main concern boils down to "does this
  // mutation affect any ongoing navigations or any current state.matches
  // values?".  If not, it should be safe to update in place.
  let routeUpdates = {};
  for (let lazyRouteProperty in lazyRoute) {
    let staticRouteValue = routeToUpdate[lazyRouteProperty];
    let isPropertyStaticallyDefined = staticRouteValue !== undefined &&
    // This property isn't static since it should always be updated based
    // on the route updates
    lazyRouteProperty !== "hasErrorBoundary";
    warning(!isPropertyStaticallyDefined, "Route \"" + routeToUpdate.id + "\" has a static property \"" + lazyRouteProperty + "\" " + "defined but its lazy function is also returning a value for this property. " + ("The lazy route property \"" + lazyRouteProperty + "\" will be ignored."));
    if (!isPropertyStaticallyDefined && !immutableRouteKeys.has(lazyRouteProperty)) {
      routeUpdates[lazyRouteProperty] = lazyRoute[lazyRouteProperty];
    }
  }
  // Mutate the route with the provided updates.  Do this first so we pass
  // the updated version to mapRouteProperties
  Object.assign(routeToUpdate, routeUpdates);
  // Mutate the `hasErrorBoundary` property on the route based on the route
  // updates and remove the `lazy` function so we don't resolve the lazy
  // route again.
  Object.assign(routeToUpdate, _extends({}, mapRouteProperties(routeToUpdate), {
    lazy: undefined
  }));
}
// Default implementation of `dataStrategy` which fetches all loaders in parallel
async function defaultDataStrategy(_ref4) {
  let {
    matches
  } = _ref4;
  let matchesToLoad = matches.filter(m => m.shouldLoad);
  let results = await Promise.all(matchesToLoad.map(m => m.resolve()));
  return results.reduce((acc, result, i) => Object.assign(acc, {
    [matchesToLoad[i].route.id]: result
  }), {});
}
async function callDataStrategyImpl(dataStrategyImpl, type, state, request, matchesToLoad, matches, fetcherKey, manifest, mapRouteProperties, requestContext) {
  let loadRouteDefinitionsPromises = matches.map(m => m.route.lazy ? loadLazyRouteModule(m.route, mapRouteProperties, manifest) : undefined);
  let dsMatches = matches.map((match, i) => {
    let loadRoutePromise = loadRouteDefinitionsPromises[i];
    let shouldLoad = matchesToLoad.some(m => m.route.id === match.route.id);
    // `resolve` encapsulates route.lazy(), executing the loader/action,
    // and mapping return values/thrown errors to a `DataStrategyResult`.  Users
    // can pass a callback to take fine-grained control over the execution
    // of the loader/action
    let resolve = async handlerOverride => {
      if (handlerOverride && request.method === "GET" && (match.route.lazy || match.route.loader)) {
        shouldLoad = true;
      }
      return shouldLoad ? callLoaderOrAction(type, request, match, loadRoutePromise, handlerOverride, requestContext) : Promise.resolve({
        type: ResultType.data,
        result: undefined
      });
    };
    return _extends({}, match, {
      shouldLoad,
      resolve
    });
  });
  // Send all matches here to allow for a middleware-type implementation.
  // handler will be a no-op for unneeded routes and we filter those results
  // back out below.
  let results = await dataStrategyImpl({
    matches: dsMatches,
    request,
    params: matches[0].params,
    fetcherKey,
    context: requestContext
  });
  // Wait for all routes to load here but 'swallow the error since we want
  // it to bubble up from the `await loadRoutePromise` in `callLoaderOrAction` -
  // called from `match.resolve()`
  try {
    await Promise.all(loadRouteDefinitionsPromises);
  } catch (e) {
    // No-op
  }
  return results;
}
// Default logic for calling a loader/action is the user has no specified a dataStrategy
async function callLoaderOrAction(type, request, match, loadRoutePromise, handlerOverride, staticContext) {
  let result;
  let onReject;
  let runHandler = handler => {
    // Setup a promise we can race against so that abort signals short circuit
    let reject;
    // This will never resolve so safe to type it as Promise<DataStrategyResult> to
    // satisfy the function return value
    let abortPromise = new Promise((_, r) => reject = r);
    onReject = () => reject();
    request.signal.addEventListener("abort", onReject);
    let actualHandler = ctx => {
      if (typeof handler !== "function") {
        return Promise.reject(new Error("You cannot call the handler for a route which defines a boolean " + ("\"" + type + "\" [routeId: " + match.route.id + "]")));
      }
      return handler({
        request,
        params: match.params,
        context: staticContext
      }, ...(ctx !== undefined ? [ctx] : []));
    };
    let handlerPromise = (async () => {
      try {
        let val = await (handlerOverride ? handlerOverride(ctx => actualHandler(ctx)) : actualHandler());
        return {
          type: "data",
          result: val
        };
      } catch (e) {
        return {
          type: "error",
          result: e
        };
      }
    })();
    return Promise.race([handlerPromise, abortPromise]);
  };
  try {
    let handler = match.route[type];
    // If we have a route.lazy promise, await that first
    if (loadRoutePromise) {
      if (handler) {
        // Run statically defined handler in parallel with lazy()
        let handlerError;
        let [value] = await Promise.all([
        // If the handler throws, don't let it immediately bubble out,
        // since we need to let the lazy() execution finish so we know if this
        // route has a boundary that can handle the error
        runHandler(handler).catch(e => {
          handlerError = e;
        }), loadRoutePromise]);
        if (handlerError !== undefined) {
          throw handlerError;
        }
        result = value;
      } else {
        // Load lazy route module, then run any returned handler
        await loadRoutePromise;
        handler = match.route[type];
        if (handler) {
          // Handler still runs even if we got interrupted to maintain consistency
          // with un-abortable behavior of handler execution on non-lazy or
          // previously-lazy-loaded routes
          result = await runHandler(handler);
        } else if (type === "action") {
          let url = new URL(request.url);
          let pathname = url.pathname + url.search;
          throw getInternalRouterError(405, {
            method: request.method,
            pathname,
            routeId: match.route.id
          });
        } else {
          // lazy() route has no loader to run.  Short circuit here so we don't
          // hit the invariant below that errors on returning undefined.
          return {
            type: ResultType.data,
            result: undefined
          };
        }
      }
    } else if (!handler) {
      let url = new URL(request.url);
      let pathname = url.pathname + url.search;
      throw getInternalRouterError(404, {
        pathname
      });
    } else {
      result = await runHandler(handler);
    }
    invariant(result.result !== undefined, "You defined " + (type === "action" ? "an action" : "a loader") + " for route " + ("\"" + match.route.id + "\" but didn't return anything from your `" + type + "` ") + "function. Please return a value or `null`.");
  } catch (e) {
    // We should already be catching and converting normal handler executions to
    // DataStrategyResults and returning them, so anything that throws here is an
    // unexpected error we still need to wrap
    return {
      type: ResultType.error,
      result: e
    };
  } finally {
    if (onReject) {
      request.signal.removeEventListener("abort", onReject);
    }
  }
  return result;
}
async function convertDataStrategyResultToDataResult(dataStrategyResult) {
  let {
    result,
    type
  } = dataStrategyResult;
  if (isResponse(result)) {
    let data;
    try {
      let contentType = result.headers.get("Content-Type");
      // Check between word boundaries instead of startsWith() due to the last
      // paragraph of https://httpwg.org/specs/rfc9110.html#field.content-type
      if (contentType && /\bapplication\/json\b/.test(contentType)) {
        if (result.body == null) {
          data = null;
        } else {
          data = await result.json();
        }
      } else {
        data = await result.text();
      }
    } catch (e) {
      return {
        type: ResultType.error,
        error: e
      };
    }
    if (type === ResultType.error) {
      return {
        type: ResultType.error,
        error: new ErrorResponseImpl(result.status, result.statusText, data),
        statusCode: result.status,
        headers: result.headers
      };
    }
    return {
      type: ResultType.data,
      data,
      statusCode: result.status,
      headers: result.headers
    };
  }
  if (type === ResultType.error) {
    if (isDataWithResponseInit(result)) {
      var _result$init3, _result$init4;
      if (result.data instanceof Error) {
        var _result$init, _result$init2;
        return {
          type: ResultType.error,
          error: result.data,
          statusCode: (_result$init = result.init) == null ? void 0 : _result$init.status,
          headers: (_result$init2 = result.init) != null && _result$init2.headers ? new Headers(result.init.headers) : undefined
        };
      }
      // Convert thrown data() to ErrorResponse instances
      return {
        type: ResultType.error,
        error: new ErrorResponseImpl(((_result$init3 = result.init) == null ? void 0 : _result$init3.status) || 500, undefined, result.data),
        statusCode: isRouteErrorResponse(result) ? result.status : undefined,
        headers: (_result$init4 = result.init) != null && _result$init4.headers ? new Headers(result.init.headers) : undefined
      };
    }
    return {
      type: ResultType.error,
      error: result,
      statusCode: isRouteErrorResponse(result) ? result.status : undefined
    };
  }
  if (isDeferredData(result)) {
    var _result$init5, _result$init6;
    return {
      type: ResultType.deferred,
      deferredData: result,
      statusCode: (_result$init5 = result.init) == null ? void 0 : _result$init5.status,
      headers: ((_result$init6 = result.init) == null ? void 0 : _result$init6.headers) && new Headers(result.init.headers)
    };
  }
  if (isDataWithResponseInit(result)) {
    var _result$init7, _result$init8;
    return {
      type: ResultType.data,
      data: result.data,
      statusCode: (_result$init7 = result.init) == null ? void 0 : _result$init7.status,
      headers: (_result$init8 = result.init) != null && _result$init8.headers ? new Headers(result.init.headers) : undefined
    };
  }
  return {
    type: ResultType.data,
    data: result
  };
}
// Support relative routing in internal redirects
function normalizeRelativeRoutingRedirectResponse(response, request, routeId, matches, basename, v7_relativeSplatPath) {
  let location = response.headers.get("Location");
  invariant(location, "Redirects returned/thrown from loaders/actions must have a Location header");
  if (!ABSOLUTE_URL_REGEX.test(location)) {
    let trimmedMatches = matches.slice(0, matches.findIndex(m => m.route.id === routeId) + 1);
    location = normalizeTo(new URL(request.url), trimmedMatches, basename, true, location, v7_relativeSplatPath);
    response.headers.set("Location", location);
  }
  return response;
}
function normalizeRedirectLocation(location, currentUrl, basename, historyInstance) {
  // Match Chrome's behavior:
  // https://github.com/chromium/chromium/blob/216dbeb61db0c667e62082e5f5400a32d6983df3/content/public/common/url_utils.cc#L82
  let invalidProtocols = ["about:", "blob:", "chrome:", "chrome-untrusted:", "content:", "data:", "devtools:", "file:", "filesystem:",
  // eslint-disable-next-line no-script-url
  "javascript:"];
  if (ABSOLUTE_URL_REGEX.test(location)) {
    // Strip off the protocol+origin for same-origin + same-basename absolute redirects
    let normalizedLocation = location;
    let url = normalizedLocation.startsWith("//") ? new URL(currentUrl.protocol + normalizedLocation) : new URL(normalizedLocation);
    if (invalidProtocols.includes(url.protocol)) {
      throw new Error("Invalid redirect location");
    }
    let isSameBasename = stripBasename(url.pathname, basename) != null;
    if (url.origin === currentUrl.origin && isSameBasename) {
      return removeDoubleSlashes(url.pathname) + url.search + url.hash;
    }
  }
  try {
    let url = historyInstance.createURL(location);
    if (invalidProtocols.includes(url.protocol)) {
      throw new Error("Invalid redirect location");
    }
  } catch (e) {}
  return location;
}
// Utility method for creating the Request instances for loaders/actions during
// client-side navigations and fetches.  During SSR we will always have a
// Request instance from the static handler (query/queryRoute)
function createClientSideRequest(history, location, signal, submission) {
  let url = history.createURL(stripHashFromPath(location)).toString();
  let init = {
    signal
  };
  if (submission && isMutationMethod(submission.formMethod)) {
    let {
      formMethod,
      formEncType
    } = submission;
    // Didn't think we needed this but it turns out unlike other methods, patch
    // won't be properly normalized to uppercase and results in a 405 error.
    // See: https://fetch.spec.whatwg.org/#concept-method
    init.method = formMethod.toUpperCase();
    if (formEncType === "application/json") {
      init.headers = new Headers({
        "Content-Type": formEncType
      });
      init.body = JSON.stringify(submission.json);
    } else if (formEncType === "text/plain") {
      // Content-Type is inferred (https://fetch.spec.whatwg.org/#dom-request)
      init.body = submission.text;
    } else if (formEncType === "application/x-www-form-urlencoded" && submission.formData) {
      // Content-Type is inferred (https://fetch.spec.whatwg.org/#dom-request)
      init.body = convertFormDataToSearchParams(submission.formData);
    } else {
      // Content-Type is inferred (https://fetch.spec.whatwg.org/#dom-request)
      init.body = submission.formData;
    }
  }
  return new Request(url, init);
}
function convertFormDataToSearchParams(formData) {
  let searchParams = new URLSearchParams();
  for (let [key, value] of formData.entries()) {
    // https://html.spec.whatwg.org/multipage/form-control-infrastructure.html#converting-an-entry-list-to-a-list-of-name-value-pairs
    searchParams.append(key, typeof value === "string" ? value : value.name);
  }
  return searchParams;
}
function convertSearchParamsToFormData(searchParams) {
  let formData = new FormData();
  for (let [key, value] of searchParams.entries()) {
    formData.append(key, value);
  }
  return formData;
}
function processRouteLoaderData(matches, results, pendingActionResult, activeDeferreds, skipLoaderErrorBubbling) {
  // Fill in loaderData/errors from our loaders
  let loaderData = {};
  let errors = null;
  let statusCode;
  let foundError = false;
  let loaderHeaders = {};
  let pendingError = pendingActionResult && isErrorResult(pendingActionResult[1]) ? pendingActionResult[1].error : undefined;
  // Process loader results into state.loaderData/state.errors
  matches.forEach(match => {
    if (!(match.route.id in results)) {
      return;
    }
    let id = match.route.id;
    let result = results[id];
    invariant(!isRedirectResult(result), "Cannot handle redirect results in processLoaderData");
    if (isErrorResult(result)) {
      let error = result.error;
      // If we have a pending action error, we report it at the highest-route
      // that throws a loader error, and then clear it out to indicate that
      // it was consumed
      if (pendingError !== undefined) {
        error = pendingError;
        pendingError = undefined;
      }
      errors = errors || {};
      if (skipLoaderErrorBubbling) {
        errors[id] = error;
      } else {
        // Look upwards from the matched route for the closest ancestor error
        // boundary, defaulting to the root match.  Prefer higher error values
        // if lower errors bubble to the same boundary
        let boundaryMatch = findNearestBoundary(matches, id);
        if (errors[boundaryMatch.route.id] == null) {
          errors[boundaryMatch.route.id] = error;
        }
      }
      // Clear our any prior loaderData for the throwing route
      loaderData[id] = undefined;
      // Once we find our first (highest) error, we set the status code and
      // prevent deeper status codes from overriding
      if (!foundError) {
        foundError = true;
        statusCode = isRouteErrorResponse(result.error) ? result.error.status : 500;
      }
      if (result.headers) {
        loaderHeaders[id] = result.headers;
      }
    } else {
      if (isDeferredResult(result)) {
        activeDeferreds.set(id, result.deferredData);
        loaderData[id] = result.deferredData.data;
        // Error status codes always override success status codes, but if all
        // loaders are successful we take the deepest status code.
        if (result.statusCode != null && result.statusCode !== 200 && !foundError) {
          statusCode = result.statusCode;
        }
        if (result.headers) {
          loaderHeaders[id] = result.headers;
        }
      } else {
        loaderData[id] = result.data;
        // Error status codes always override success status codes, but if all
        // loaders are successful we take the deepest status code.
        if (result.statusCode && result.statusCode !== 200 && !foundError) {
          statusCode = result.statusCode;
        }
        if (result.headers) {
          loaderHeaders[id] = result.headers;
        }
      }
    }
  });
  // If we didn't consume the pending action error (i.e., all loaders
  // resolved), then consume it here.  Also clear out any loaderData for the
  // throwing route
  if (pendingError !== undefined && pendingActionResult) {
    errors = {
      [pendingActionResult[0]]: pendingError
    };
    loaderData[pendingActionResult[0]] = undefined;
  }
  return {
    loaderData,
    errors,
    statusCode: statusCode || 200,
    loaderHeaders
  };
}
function processLoaderData(state, matches, results, pendingActionResult, revalidatingFetchers, fetcherResults, activeDeferreds) {
  let {
    loaderData,
    errors
  } = processRouteLoaderData(matches, results, pendingActionResult, activeDeferreds, false // This method is only called client side so we always want to bubble
  );
  // Process results from our revalidating fetchers
  revalidatingFetchers.forEach(rf => {
    let {
      key,
      match,
      controller
    } = rf;
    let result = fetcherResults[key];
    invariant(result, "Did not find corresponding fetcher result");
    // Process fetcher non-redirect errors
    if (controller && controller.signal.aborted) {
      // Nothing to do for aborted fetchers
      return;
    } else if (isErrorResult(result)) {
      let boundaryMatch = findNearestBoundary(state.matches, match == null ? void 0 : match.route.id);
      if (!(errors && errors[boundaryMatch.route.id])) {
        errors = _extends({}, errors, {
          [boundaryMatch.route.id]: result.error
        });
      }
      state.fetchers.delete(key);
    } else if (isRedirectResult(result)) {
      // Should never get here, redirects should get processed above, but we
      // keep this to type narrow to a success result in the else
      invariant(false, "Unhandled fetcher revalidation redirect");
    } else if (isDeferredResult(result)) {
      // Should never get here, deferred data should be awaited for fetchers
      // in resolveDeferredResults
      invariant(false, "Unhandled fetcher deferred data");
    } else {
      let doneFetcher = getDoneFetcher(result.data);
      state.fetchers.set(key, doneFetcher);
    }
  });
  return {
    loaderData,
    errors
  };
}
function mergeLoaderData(loaderData, newLoaderData, matches, errors) {
  let mergedLoaderData = _extends({}, newLoaderData);
  for (let match of matches) {
    let id = match.route.id;
    if (newLoaderData.hasOwnProperty(id)) {
      if (newLoaderData[id] !== undefined) {
        mergedLoaderData[id] = newLoaderData[id];
      }
    } else if (loaderData[id] !== undefined && match.route.loader) {
      // Preserve existing keys not included in newLoaderData and where a loader
      // wasn't removed by HMR
      mergedLoaderData[id] = loaderData[id];
    }
    if (errors && errors.hasOwnProperty(id)) {
      // Don't keep any loader data below the boundary
      break;
    }
  }
  return mergedLoaderData;
}
function getActionDataForCommit(pendingActionResult) {
  if (!pendingActionResult) {
    return {};
  }
  return isErrorResult(pendingActionResult[1]) ? {
    // Clear out prior actionData on errors
    actionData: {}
  } : {
    actionData: {
      [pendingActionResult[0]]: pendingActionResult[1].data
    }
  };
}
// Find the nearest error boundary, looking upwards from the leaf route (or the
// route specified by routeId) for the closest ancestor error boundary,
// defaulting to the root match
function findNearestBoundary(matches, routeId) {
  let eligibleMatches = routeId ? matches.slice(0, matches.findIndex(m => m.route.id === routeId) + 1) : [...matches];
  return eligibleMatches.reverse().find(m => m.route.hasErrorBoundary === true) || matches[0];
}
function getShortCircuitMatches(routes) {
  // Prefer a root layout route if present, otherwise shim in a route object
  let route = routes.length === 1 ? routes[0] : routes.find(r => r.index || !r.path || r.path === "/") || {
    id: "__shim-error-route__"
  };
  return {
    matches: [{
      params: {},
      pathname: "",
      pathnameBase: "",
      route
    }],
    route
  };
}
function getInternalRouterError(status, _temp5) {
  let {
    pathname,
    routeId,
    method,
    type,
    message
  } = _temp5 === void 0 ? {} : _temp5;
  let statusText = "Unknown Server Error";
  let errorMessage = "Unknown @remix-run/router error";
  if (status === 400) {
    statusText = "Bad Request";
    if (method && pathname && routeId) {
      errorMessage = "You made a " + method + " request to \"" + pathname + "\" but " + ("did not provide a `loader` for route \"" + routeId + "\", ") + "so there is no way to handle the request.";
    } else if (type === "defer-action") {
      errorMessage = "defer() is not supported in actions";
    } else if (type === "invalid-body") {
      errorMessage = "Unable to encode submission body";
    }
  } else if (status === 403) {
    statusText = "Forbidden";
    errorMessage = "Route \"" + routeId + "\" does not match URL \"" + pathname + "\"";
  } else if (status === 404) {
    statusText = "Not Found";
    errorMessage = "No route matches URL \"" + pathname + "\"";
  } else if (status === 405) {
    statusText = "Method Not Allowed";
    if (method && pathname && routeId) {
      errorMessage = "You made a " + method.toUpperCase() + " request to \"" + pathname + "\" but " + ("did not provide an `action` for route \"" + routeId + "\", ") + "so there is no way to handle the request.";
    } else if (method) {
      errorMessage = "Invalid request method \"" + method.toUpperCase() + "\"";
    }
  }
  return new ErrorResponseImpl(status || 500, statusText, new Error(errorMessage), true);
}
// Find any returned redirect errors, starting from the lowest match
function findRedirect(results) {
  let entries = Object.entries(results);
  for (let i = entries.length - 1; i >= 0; i--) {
    let [key, result] = entries[i];
    if (isRedirectResult(result)) {
      return {
        key,
        result
      };
    }
  }
}
function stripHashFromPath(path) {
  let parsedPath = typeof path === "string" ? parsePath(path) : path;
  return createPath(_extends({}, parsedPath, {
    hash: ""
  }));
}
function isHashChangeOnly(a, b) {
  if (a.pathname !== b.pathname || a.search !== b.search) {
    return false;
  }
  if (a.hash === "") {
    // /page -> /page#hash
    return b.hash !== "";
  } else if (a.hash === b.hash) {
    // /page#hash -> /page#hash
    return true;
  } else if (b.hash !== "") {
    // /page#hash -> /page#other
    return true;
  }
  // If the hash is removed the browser will re-perform a request to the server
  // /page#hash -> /page
  return false;
}
function isDataStrategyResult(result) {
  return result != null && typeof result === "object" && "type" in result && "result" in result && (result.type === ResultType.data || result.type === ResultType.error);
}
function isRedirectDataStrategyResultResult(result) {
  return isResponse(result.result) && redirectStatusCodes.has(result.result.status);
}
function isDeferredResult(result) {
  return result.type === ResultType.deferred;
}
function isErrorResult(result) {
  return result.type === ResultType.error;
}
function isRedirectResult(result) {
  return (result && result.type) === ResultType.redirect;
}
function isDataWithResponseInit(value) {
  return typeof value === "object" && value != null && "type" in value && "data" in value && "init" in value && value.type === "DataWithResponseInit";
}
function isDeferredData(value) {
  let deferred = value;
  return deferred && typeof deferred === "object" && typeof deferred.data === "object" && typeof deferred.subscribe === "function" && typeof deferred.cancel === "function" && typeof deferred.resolveData === "function";
}
function isResponse(value) {
  return value != null && typeof value.status === "number" && typeof value.statusText === "string" && typeof value.headers === "object" && typeof value.body !== "undefined";
}
function isRedirectResponse(result) {
  if (!isResponse(result)) {
    return false;
  }
  let status = result.status;
  let location = result.headers.get("Location");
  return status >= 300 && status <= 399 && location != null;
}
function isValidMethod(method) {
  return validRequestMethods.has(method.toLowerCase());
}
function isMutationMethod(method) {
  return validMutationMethods.has(method.toLowerCase());
}
async function resolveNavigationDeferredResults(matches, results, signal, currentMatches, currentLoaderData) {
  let entries = Object.entries(results);
  for (let index = 0; index < entries.length; index++) {
    let [routeId, result] = entries[index];
    let match = matches.find(m => (m == null ? void 0 : m.route.id) === routeId);
    // If we don't have a match, then we can have a deferred result to do
    // anything with.  This is for revalidating fetchers where the route was
    // removed during HMR
    if (!match) {
      continue;
    }
    let currentMatch = currentMatches.find(m => m.route.id === match.route.id);
    let isRevalidatingLoader = currentMatch != null && !isNewRouteInstance(currentMatch, match) && (currentLoaderData && currentLoaderData[match.route.id]) !== undefined;
    if (isDeferredResult(result) && isRevalidatingLoader) {
      // Note: we do not have to touch activeDeferreds here since we race them
      // against the signal in resolveDeferredData and they'll get aborted
      // there if needed
      await resolveDeferredData(result, signal, false).then(result => {
        if (result) {
          results[routeId] = result;
        }
      });
    }
  }
}
async function resolveFetcherDeferredResults(matches, results, revalidatingFetchers) {
  for (let index = 0; index < revalidatingFetchers.length; index++) {
    let {
      key,
      routeId,
      controller
    } = revalidatingFetchers[index];
    let result = results[key];
    let match = matches.find(m => (m == null ? void 0 : m.route.id) === routeId);
    // If we don't have a match, then we can have a deferred result to do
    // anything with.  This is for revalidating fetchers where the route was
    // removed during HMR
    if (!match) {
      continue;
    }
    if (isDeferredResult(result)) {
      // Note: we do not have to touch activeDeferreds here since we race them
      // against the signal in resolveDeferredData and they'll get aborted
      // there if needed
      invariant(controller, "Expected an AbortController for revalidating fetcher deferred result");
      await resolveDeferredData(result, controller.signal, true).then(result => {
        if (result) {
          results[key] = result;
        }
      });
    }
  }
}
async function resolveDeferredData(result, signal, unwrap) {
  if (unwrap === void 0) {
    unwrap = false;
  }
  let aborted = await result.deferredData.resolveData(signal);
  if (aborted) {
    return;
  }
  if (unwrap) {
    try {
      return {
        type: ResultType.data,
        data: result.deferredData.unwrappedData
      };
    } catch (e) {
      // Handle any TrackedPromise._error values encountered while unwrapping
      return {
        type: ResultType.error,
        error: e
      };
    }
  }
  return {
    type: ResultType.data,
    data: result.deferredData.data
  };
}
function hasNakedIndexQuery(search) {
  return new URLSearchParams(search).getAll("index").some(v => v === "");
}
function getTargetMatch(matches, location) {
  let search = typeof location === "string" ? parsePath(location).search : location.search;
  if (matches[matches.length - 1].route.index && hasNakedIndexQuery(search || "")) {
    // Return the leaf index route when index is present
    return matches[matches.length - 1];
  }
  // Otherwise grab the deepest "path contributing" match (ignoring index and
  // pathless layout routes)
  let pathMatches = getPathContributingMatches(matches);
  return pathMatches[pathMatches.length - 1];
}
function getSubmissionFromNavigation(navigation) {
  let {
    formMethod,
    formAction,
    formEncType,
    text,
    formData,
    json
  } = navigation;
  if (!formMethod || !formAction || !formEncType) {
    return;
  }
  if (text != null) {
    return {
      formMethod,
      formAction,
      formEncType,
      formData: undefined,
      json: undefined,
      text
    };
  } else if (formData != null) {
    return {
      formMethod,
      formAction,
      formEncType,
      formData,
      json: undefined,
      text: undefined
    };
  } else if (json !== undefined) {
    return {
      formMethod,
      formAction,
      formEncType,
      formData: undefined,
      json,
      text: undefined
    };
  }
}
function getLoadingNavigation(location, submission) {
  if (submission) {
    let navigation = {
      state: "loading",
      location,
      formMethod: submission.formMethod,
      formAction: submission.formAction,
      formEncType: submission.formEncType,
      formData: submission.formData,
      json: submission.json,
      text: submission.text
    };
    return navigation;
  } else {
    let navigation = {
      state: "loading",
      location,
      formMethod: undefined,
      formAction: undefined,
      formEncType: undefined,
      formData: undefined,
      json: undefined,
      text: undefined
    };
    return navigation;
  }
}
function getSubmittingNavigation(location, submission) {
  let navigation = {
    state: "submitting",
    location,
    formMethod: submission.formMethod,
    formAction: submission.formAction,
    formEncType: submission.formEncType,
    formData: submission.formData,
    json: submission.json,
    text: submission.text
  };
  return navigation;
}
function getLoadingFetcher(submission, data) {
  if (submission) {
    let fetcher = {
      state: "loading",
      formMethod: submission.formMethod,
      formAction: submission.formAction,
      formEncType: submission.formEncType,
      formData: submission.formData,
      json: submission.json,
      text: submission.text,
      data
    };
    return fetcher;
  } else {
    let fetcher = {
      state: "loading",
      formMethod: undefined,
      formAction: undefined,
      formEncType: undefined,
      formData: undefined,
      json: undefined,
      text: undefined,
      data
    };
    return fetcher;
  }
}
function getSubmittingFetcher(submission, existingFetcher) {
  let fetcher = {
    state: "submitting",
    formMethod: submission.formMethod,
    formAction: submission.formAction,
    formEncType: submission.formEncType,
    formData: submission.formData,
    json: submission.json,
    text: submission.text,
    data: existingFetcher ? existingFetcher.data : undefined
  };
  return fetcher;
}
function getDoneFetcher(data) {
  let fetcher = {
    state: "idle",
    formMethod: undefined,
    formAction: undefined,
    formEncType: undefined,
    formData: undefined,
    json: undefined,
    text: undefined,
    data
  };
  return fetcher;
}
function restoreAppliedTransitions(_window, transitions) {
  try {
    let sessionPositions = _window.sessionStorage.getItem(TRANSITIONS_STORAGE_KEY);
    if (sessionPositions) {
      let json = JSON.parse(sessionPositions);
      for (let [k, v] of Object.entries(json || {})) {
        if (v && Array.isArray(v)) {
          transitions.set(k, new Set(v || []));
        }
      }
    }
  } catch (e) {
    // no-op, use default empty object
  }
}
function persistAppliedTransitions(_window, transitions) {
  if (transitions.size > 0) {
    let json = {};
    for (let [k, v] of transitions) {
      json[k] = [...v];
    }
    try {
      _window.sessionStorage.setItem(TRANSITIONS_STORAGE_KEY, JSON.stringify(json));
    } catch (error) {
      warning(false, "Failed to save applied view transitions in sessionStorage (" + error + ").");
    }
  }
}
//#endregion


//# sourceMappingURL=router.js.map

;// ./node_modules/react-router/dist/index.js
/* unused harmony import specifier */ var dist_React;
/* unused harmony import specifier */ var UNSAFE_invariant;
/* unused harmony import specifier */ var dist_joinPaths;
/* unused harmony import specifier */ var dist_matchPath;
/* unused harmony import specifier */ var UNSAFE_decodePath;
/* unused harmony import specifier */ var UNSAFE_getResolveToMatches;
/* unused harmony import specifier */ var dist_resolveTo;
/* unused harmony import specifier */ var UNSAFE_convertRouteMatchToUiMatch;
/* unused harmony import specifier */ var dist_stripBasename;
/* unused harmony import specifier */ var dist_IDLE_BLOCKER;
/* unused harmony import specifier */ var dist_createMemoryHistory;
/* unused harmony import specifier */ var dist_createRouter;
/**
 * React Router v6.30.4
 *
 * Copyright (c) Remix Software Inc.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE.md file in the root directory of this source tree.
 *
 * @license MIT
 */




function dist_extends() {
  return dist_extends = Object.assign ? Object.assign.bind() : function (n) {
    for (var e = 1; e < arguments.length; e++) {
      var t = arguments[e];
      for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]);
    }
    return n;
  }, dist_extends.apply(null, arguments);
}

// Create react-specific types from the agnostic types in @remix-run/router to
// export from react-router

const DataRouterContext = /*#__PURE__*/external_React_namespaceObject.createContext(null);
if (false) // removed by dead control flow
{}
const DataRouterStateContext = /*#__PURE__*/external_React_namespaceObject.createContext(null);
if (false) // removed by dead control flow
{}
const AwaitContext = /*#__PURE__*/external_React_namespaceObject.createContext(null);
if (false) // removed by dead control flow
{}

/**
 * A Navigator is a "location changer"; it's how you get to different locations.
 *
 * Every history instance conforms to the Navigator interface, but the
 * distinction is useful primarily when it comes to the low-level `<Router>` API
 * where both the location and a navigator must be provided separately in order
 * to avoid "tearing" that may occur in a suspense-enabled app if the action
 * and/or location were to be read directly from the history instance.
 */

const NavigationContext = /*#__PURE__*/external_React_namespaceObject.createContext(null);
if (false) // removed by dead control flow
{}
const LocationContext = /*#__PURE__*/external_React_namespaceObject.createContext(null);
if (false) // removed by dead control flow
{}
const RouteContext = /*#__PURE__*/external_React_namespaceObject.createContext({
  outlet: null,
  matches: [],
  isDataRoute: false
});
if (false) // removed by dead control flow
{}
const RouteErrorContext = /*#__PURE__*/external_React_namespaceObject.createContext(null);
if (false) // removed by dead control flow
{}

/**
 * Returns the full href for the given "to" value. This is useful for building
 * custom links that are also accessible and preserve right-click behavior.
 *
 * @see https://reactrouter.com/v6/hooks/use-href
 */
function useHref(to, _temp) {
  let {
    relative
  } = _temp === void 0 ? {} : _temp;
  !useInRouterContext() ?  false ? 0 : UNSAFE_invariant(false) : void 0;
  let {
    basename,
    navigator
  } = dist_React.useContext(NavigationContext);
  let {
    hash,
    pathname,
    search
  } = useResolvedPath(to, {
    relative
  });
  let joinedPathname = pathname;

  // If we're operating within a basename, prepend it to the pathname prior
  // to creating the href.  If this is a root navigation, then just use the raw
  // basename which allows the basename to have full control over the presence
  // of a trailing slash on root links
  if (basename !== "/") {
    joinedPathname = pathname === "/" ? basename : dist_joinPaths([basename, pathname]);
  }
  return navigator.createHref({
    pathname: joinedPathname,
    search,
    hash
  });
}

/**
 * Returns true if this component is a descendant of a `<Router>`.
 *
 * @see https://reactrouter.com/v6/hooks/use-in-router-context
 */
function useInRouterContext() {
  return external_React_namespaceObject.useContext(LocationContext) != null;
}

/**
 * Returns the current location object, which represents the current URL in web
 * browsers.
 *
 * Note: If you're using this it may mean you're doing some of your own
 * "routing" in your app, and we'd like to know what your use case is. We may
 * be able to provide something higher-level to better suit your needs.
 *
 * @see https://reactrouter.com/v6/hooks/use-location
 */
function useLocation() {
  !useInRouterContext() ?  false ? 0 : invariant(false) : void 0;
  return external_React_namespaceObject.useContext(LocationContext).location;
}

/**
 * Returns the current navigation action which describes how the router came to
 * the current location, either by a pop, push, or replace on the history stack.
 *
 * @see https://reactrouter.com/v6/hooks/use-navigation-type
 */
function useNavigationType() {
  return dist_React.useContext(LocationContext).navigationType;
}

/**
 * Returns a PathMatch object if the given pattern matches the current URL.
 * This is useful for components that need to know "active" state, e.g.
 * `<NavLink>`.
 *
 * @see https://reactrouter.com/v6/hooks/use-match
 */
function useMatch(pattern) {
  !useInRouterContext() ?  false ? 0 : UNSAFE_invariant(false) : void 0;
  let {
    pathname
  } = useLocation();
  return dist_React.useMemo(() => dist_matchPath(pattern, UNSAFE_decodePath(pathname)), [pathname, pattern]);
}

/**
 * The interface for the navigate() function returned from useNavigate().
 */

const navigateEffectWarning = (/* unused pure expression or super */ null && ("You should call navigate() in a React.useEffect(), not when " + "your component is first rendered."));

// Mute warnings for calls to useNavigate in SSR environments
function useIsomorphicLayoutEffect(cb) {
  let isStatic = external_React_namespaceObject.useContext(NavigationContext).static;
  if (!isStatic) {
    // We should be able to get rid of this once react 18.3 is released
    // See: https://github.com/facebook/react/pull/26395
    // eslint-disable-next-line react-hooks/rules-of-hooks
    external_React_namespaceObject.useLayoutEffect(cb);
  }
}

/**
 * Returns an imperative method for changing the location. Used by `<Link>`s, but
 * may also be used by other elements to change the location.
 *
 * @see https://reactrouter.com/v6/hooks/use-navigate
 */
function useNavigate() {
  let {
    isDataRoute
  } = external_React_namespaceObject.useContext(RouteContext);
  // Conditional usage is OK here because the usage of a data router is static
  // eslint-disable-next-line react-hooks/rules-of-hooks
  return isDataRoute ? useNavigateStable() : useNavigateUnstable();
}
function useNavigateUnstable() {
  !useInRouterContext() ?  false ? 0 : invariant(false) : void 0;
  let dataRouterContext = external_React_namespaceObject.useContext(DataRouterContext);
  let {
    basename,
    future,
    navigator
  } = external_React_namespaceObject.useContext(NavigationContext);
  let {
    matches
  } = external_React_namespaceObject.useContext(RouteContext);
  let {
    pathname: locationPathname
  } = useLocation();
  let routePathnamesJson = JSON.stringify(getResolveToMatches(matches, future.v7_relativeSplatPath));
  let activeRef = external_React_namespaceObject.useRef(false);
  useIsomorphicLayoutEffect(() => {
    activeRef.current = true;
  });
  let navigate = external_React_namespaceObject.useCallback(function (to, options) {
    if (options === void 0) {
      options = {};
    }
     false ? 0 : void 0;

    // Short circuit here since if this happens on first render the navigate
    // is useless because we haven't wired up our history listener yet
    if (!activeRef.current) return;
    if (typeof to === "number") {
      navigator.go(to);
      return;
    }
    let path = resolveTo(to, JSON.parse(routePathnamesJson), locationPathname, options.relative === "path");

    // If we're operating within a basename, prepend it to the pathname prior
    // to handing off to history (but only if we're not in a data router,
    // otherwise it'll prepend the basename inside of the router).
    // If this is a root navigation, then we navigate to the raw basename
    // which allows the basename to have full control over the presence of a
    // trailing slash on root links
    if (dataRouterContext == null && basename !== "/") {
      path.pathname = path.pathname === "/" ? basename : joinPaths([basename, path.pathname]);
    }
    (!!options.replace ? navigator.replace : navigator.push)(path, options.state, options);
  }, [basename, navigator, routePathnamesJson, locationPathname, dataRouterContext]);
  return navigate;
}
const OutletContext = /*#__PURE__*/external_React_namespaceObject.createContext(null);

/**
 * Returns the context (if provided) for the child route at this level of the route
 * hierarchy.
 * @see https://reactrouter.com/v6/hooks/use-outlet-context
 */
function useOutletContext() {
  return dist_React.useContext(OutletContext);
}

/**
 * Returns the element for the child route at this level of the route
 * hierarchy. Used internally by `<Outlet>` to render child routes.
 *
 * @see https://reactrouter.com/v6/hooks/use-outlet
 */
function useOutlet(context) {
  let outlet = external_React_namespaceObject.useContext(RouteContext).outlet;
  if (outlet) {
    return /*#__PURE__*/external_React_namespaceObject.createElement(OutletContext.Provider, {
      value: context
    }, outlet);
  }
  return outlet;
}

/**
 * Returns an object of key/value pairs of the dynamic params from the current
 * URL that were matched by the route path.
 *
 * @see https://reactrouter.com/v6/hooks/use-params
 */
function useParams() {
  let {
    matches
  } = external_React_namespaceObject.useContext(RouteContext);
  let routeMatch = matches[matches.length - 1];
  return routeMatch ? routeMatch.params : {};
}

/**
 * Resolves the pathname of the given `to` value against the current location.
 *
 * @see https://reactrouter.com/v6/hooks/use-resolved-path
 */
function useResolvedPath(to, _temp2) {
  let {
    relative
  } = _temp2 === void 0 ? {} : _temp2;
  let {
    future
  } = dist_React.useContext(NavigationContext);
  let {
    matches
  } = dist_React.useContext(RouteContext);
  let {
    pathname: locationPathname
  } = useLocation();
  let routePathnamesJson = JSON.stringify(UNSAFE_getResolveToMatches(matches, future.v7_relativeSplatPath));
  return dist_React.useMemo(() => dist_resolveTo(to, JSON.parse(routePathnamesJson), locationPathname, relative === "path"), [to, routePathnamesJson, locationPathname, relative]);
}

/**
 * Returns the element of the route that matched the current location, prepared
 * with the correct context to render the remainder of the route tree. Route
 * elements in the tree must render an `<Outlet>` to render their child route's
 * element.
 *
 * @see https://reactrouter.com/v6/hooks/use-routes
 */
function useRoutes(routes, locationArg) {
  return useRoutesImpl(routes, locationArg);
}

// Internal implementation with accept optional param for RouterProvider usage
function useRoutesImpl(routes, locationArg, dataRouterState, future) {
  !useInRouterContext() ?  false ? 0 : invariant(false) : void 0;
  let {
    navigator
  } = external_React_namespaceObject.useContext(NavigationContext);
  let {
    matches: parentMatches
  } = external_React_namespaceObject.useContext(RouteContext);
  let routeMatch = parentMatches[parentMatches.length - 1];
  let parentParams = routeMatch ? routeMatch.params : {};
  let parentPathname = routeMatch ? routeMatch.pathname : "/";
  let parentPathnameBase = routeMatch ? routeMatch.pathnameBase : "/";
  let parentRoute = routeMatch && routeMatch.route;
  if (false) // removed by dead control flow
{}
  let locationFromContext = useLocation();
  let location;
  if (locationArg) {
    var _parsedLocationArg$pa;
    let parsedLocationArg = typeof locationArg === "string" ? parsePath(locationArg) : locationArg;
    !(parentPathnameBase === "/" || ((_parsedLocationArg$pa = parsedLocationArg.pathname) == null ? void 0 : _parsedLocationArg$pa.startsWith(parentPathnameBase))) ?  false ? 0 : invariant(false) : void 0;
    location = parsedLocationArg;
  } else {
    location = locationFromContext;
  }
  let pathname = location.pathname || "/";
  let remainingPathname = pathname;
  if (parentPathnameBase !== "/") {
    // Determine the remaining pathname by removing the # of URL segments the
    // parentPathnameBase has, instead of removing based on character count.
    // This is because we can't guarantee that incoming/outgoing encodings/
    // decodings will match exactly.
    // We decode paths before matching on a per-segment basis with
    // decodeURIComponent(), but we re-encode pathnames via `new URL()` so they
    // match what `window.location.pathname` would reflect.  Those don't 100%
    // align when it comes to encoded URI characters such as % and &.
    //
    // So we may end up with:
    //   pathname:           "/descendant/a%25b/match"
    //   parentPathnameBase: "/descendant/a%b"
    //
    // And the direct substring removal approach won't work :/
    let parentSegments = parentPathnameBase.replace(/^\//, "").split("/");
    let segments = pathname.replace(/^\//, "").split("/");
    remainingPathname = "/" + segments.slice(parentSegments.length).join("/");
  }
  let matches = matchRoutes(routes, {
    pathname: remainingPathname
  });
  if (false) // removed by dead control flow
{}
  let renderedMatches = _renderMatches(matches && matches.map(match => Object.assign({}, match, {
    params: Object.assign({}, parentParams, match.params),
    pathname: joinPaths([parentPathnameBase,
    // Re-encode pathnames that were decoded inside matchRoutes
    navigator.encodeLocation ? navigator.encodeLocation(match.pathname).pathname : match.pathname]),
    pathnameBase: match.pathnameBase === "/" ? parentPathnameBase : joinPaths([parentPathnameBase,
    // Re-encode pathnames that were decoded inside matchRoutes
    navigator.encodeLocation ? navigator.encodeLocation(match.pathnameBase).pathname : match.pathnameBase])
  })), parentMatches, dataRouterState, future);

  // When a user passes in a `locationArg`, the associated routes need to
  // be wrapped in a new `LocationContext.Provider` in order for `useLocation`
  // to use the scoped location instead of the global location.
  if (locationArg && renderedMatches) {
    return /*#__PURE__*/external_React_namespaceObject.createElement(LocationContext.Provider, {
      value: {
        location: dist_extends({
          pathname: "/",
          search: "",
          hash: "",
          state: null,
          key: "default"
        }, location),
        navigationType: Action.Pop
      }
    }, renderedMatches);
  }
  return renderedMatches;
}
function DefaultErrorComponent() {
  let error = useRouteError();
  let message = isRouteErrorResponse(error) ? error.status + " " + error.statusText : error instanceof Error ? error.message : JSON.stringify(error);
  let stack = error instanceof Error ? error.stack : null;
  let lightgrey = "rgba(200,200,200, 0.5)";
  let preStyles = {
    padding: "0.5rem",
    backgroundColor: lightgrey
  };
  let codeStyles = {
    padding: "2px 4px",
    backgroundColor: lightgrey
  };
  let devInfo = null;
  if (false) // removed by dead control flow
{}
  return /*#__PURE__*/external_React_namespaceObject.createElement(external_React_namespaceObject.Fragment, null, /*#__PURE__*/external_React_namespaceObject.createElement("h2", null, "Unexpected Application Error!"), /*#__PURE__*/external_React_namespaceObject.createElement("h3", {
    style: {
      fontStyle: "italic"
    }
  }, message), stack ? /*#__PURE__*/external_React_namespaceObject.createElement("pre", {
    style: preStyles
  }, stack) : null, devInfo);
}
const defaultErrorElement = /*#__PURE__*/external_React_namespaceObject.createElement(DefaultErrorComponent, null);
class RenderErrorBoundary extends external_React_namespaceObject.Component {
  constructor(props) {
    super(props);
    this.state = {
      location: props.location,
      revalidation: props.revalidation,
      error: props.error
    };
  }
  static getDerivedStateFromError(error) {
    return {
      error: error
    };
  }
  static getDerivedStateFromProps(props, state) {
    // When we get into an error state, the user will likely click "back" to the
    // previous page that didn't have an error. Because this wraps the entire
    // application, that will have no effect--the error page continues to display.
    // This gives us a mechanism to recover from the error when the location changes.
    //
    // Whether we're in an error state or not, we update the location in state
    // so that when we are in an error state, it gets reset when a new location
    // comes in and the user recovers from the error.
    if (state.location !== props.location || state.revalidation !== "idle" && props.revalidation === "idle") {
      return {
        error: props.error,
        location: props.location,
        revalidation: props.revalidation
      };
    }

    // If we're not changing locations, preserve the location but still surface
    // any new errors that may come through. We retain the existing error, we do
    // this because the error provided from the app state may be cleared without
    // the location changing.
    return {
      error: props.error !== undefined ? props.error : state.error,
      location: state.location,
      revalidation: props.revalidation || state.revalidation
    };
  }
  componentDidCatch(error, errorInfo) {
    console.error("React Router caught the following error during render", error, errorInfo);
  }
  render() {
    return this.state.error !== undefined ? /*#__PURE__*/external_React_namespaceObject.createElement(RouteContext.Provider, {
      value: this.props.routeContext
    }, /*#__PURE__*/external_React_namespaceObject.createElement(RouteErrorContext.Provider, {
      value: this.state.error,
      children: this.props.component
    })) : this.props.children;
  }
}
function RenderedRoute(_ref) {
  let {
    routeContext,
    match,
    children
  } = _ref;
  let dataRouterContext = external_React_namespaceObject.useContext(DataRouterContext);

  // Track how deep we got in our render pass to emulate SSR componentDidCatch
  // in a DataStaticRouter
  if (dataRouterContext && dataRouterContext.static && dataRouterContext.staticContext && (match.route.errorElement || match.route.ErrorBoundary)) {
    dataRouterContext.staticContext._deepestRenderedBoundaryId = match.route.id;
  }
  return /*#__PURE__*/external_React_namespaceObject.createElement(RouteContext.Provider, {
    value: routeContext
  }, children);
}
function _renderMatches(matches, parentMatches, dataRouterState, future) {
  var _dataRouterState;
  if (parentMatches === void 0) {
    parentMatches = [];
  }
  if (dataRouterState === void 0) {
    dataRouterState = null;
  }
  if (future === void 0) {
    future = null;
  }
  if (matches == null) {
    var _future;
    if (!dataRouterState) {
      return null;
    }
    if (dataRouterState.errors) {
      // Don't bail if we have data router errors so we can render them in the
      // boundary.  Use the pre-matched (or shimmed) matches
      matches = dataRouterState.matches;
    } else if ((_future = future) != null && _future.v7_partialHydration && parentMatches.length === 0 && !dataRouterState.initialized && dataRouterState.matches.length > 0) {
      // Don't bail if we're initializing with partial hydration and we have
      // router matches.  That means we're actively running `patchRoutesOnNavigation`
      // so we should render down the partial matches to the appropriate
      // `HydrateFallback`.  We only do this if `parentMatches` is empty so it
      // only impacts the root matches for `RouterProvider` and no descendant
      // `<Routes>`
      matches = dataRouterState.matches;
    } else {
      return null;
    }
  }
  let renderedMatches = matches;

  // If we have data errors, trim matches to the highest error boundary
  let errors = (_dataRouterState = dataRouterState) == null ? void 0 : _dataRouterState.errors;
  if (errors != null) {
    let errorIndex = renderedMatches.findIndex(m => m.route.id && (errors == null ? void 0 : errors[m.route.id]) !== undefined);
    !(errorIndex >= 0) ?  false ? 0 : invariant(false) : void 0;
    renderedMatches = renderedMatches.slice(0, Math.min(renderedMatches.length, errorIndex + 1));
  }

  // If we're in a partial hydration mode, detect if we need to render down to
  // a given HydrateFallback while we load the rest of the hydration data
  let renderFallback = false;
  let fallbackIndex = -1;
  if (dataRouterState && future && future.v7_partialHydration) {
    for (let i = 0; i < renderedMatches.length; i++) {
      let match = renderedMatches[i];
      // Track the deepest fallback up until the first route without data
      if (match.route.HydrateFallback || match.route.hydrateFallbackElement) {
        fallbackIndex = i;
      }
      if (match.route.id) {
        let {
          loaderData,
          errors
        } = dataRouterState;
        let needsToRunLoader = match.route.loader && loaderData[match.route.id] === undefined && (!errors || errors[match.route.id] === undefined);
        if (match.route.lazy || needsToRunLoader) {
          // We found the first route that's not ready to render (waiting on
          // lazy, or has a loader that hasn't run yet).  Flag that we need to
          // render a fallback and render up until the appropriate fallback
          renderFallback = true;
          if (fallbackIndex >= 0) {
            renderedMatches = renderedMatches.slice(0, fallbackIndex + 1);
          } else {
            renderedMatches = [renderedMatches[0]];
          }
          break;
        }
      }
    }
  }
  return renderedMatches.reduceRight((outlet, match, index) => {
    // Only data routers handle errors/fallbacks
    let error;
    let shouldRenderHydrateFallback = false;
    let errorElement = null;
    let hydrateFallbackElement = null;
    if (dataRouterState) {
      error = errors && match.route.id ? errors[match.route.id] : undefined;
      errorElement = match.route.errorElement || defaultErrorElement;
      if (renderFallback) {
        if (fallbackIndex < 0 && index === 0) {
          warningOnce("route-fallback", false, "No `HydrateFallback` element provided to render during initial hydration");
          shouldRenderHydrateFallback = true;
          hydrateFallbackElement = null;
        } else if (fallbackIndex === index) {
          shouldRenderHydrateFallback = true;
          hydrateFallbackElement = match.route.hydrateFallbackElement || null;
        }
      }
    }
    let matches = parentMatches.concat(renderedMatches.slice(0, index + 1));
    let getChildren = () => {
      let children;
      if (error) {
        children = errorElement;
      } else if (shouldRenderHydrateFallback) {
        children = hydrateFallbackElement;
      } else if (match.route.Component) {
        // Note: This is a de-optimized path since React won't re-use the
        // ReactElement since it's identity changes with each new
        // React.createElement call.  We keep this so folks can use
        // `<Route Component={...}>` in `<Routes>` but generally `Component`
        // usage is only advised in `RouterProvider` when we can convert it to
        // `element` ahead of time.
        children = /*#__PURE__*/external_React_namespaceObject.createElement(match.route.Component, null);
      } else if (match.route.element) {
        children = match.route.element;
      } else {
        children = outlet;
      }
      return /*#__PURE__*/external_React_namespaceObject.createElement(RenderedRoute, {
        match: match,
        routeContext: {
          outlet,
          matches,
          isDataRoute: dataRouterState != null
        },
        children: children
      });
    };
    // Only wrap in an error boundary within data router usages when we have an
    // ErrorBoundary/errorElement on this route.  Otherwise let it bubble up to
    // an ancestor ErrorBoundary/errorElement
    return dataRouterState && (match.route.ErrorBoundary || match.route.errorElement || index === 0) ? /*#__PURE__*/external_React_namespaceObject.createElement(RenderErrorBoundary, {
      location: dataRouterState.location,
      revalidation: dataRouterState.revalidation,
      component: errorElement,
      error: error,
      children: getChildren(),
      routeContext: {
        outlet: null,
        matches,
        isDataRoute: true
      }
    }) : getChildren();
  }, null);
}
var DataRouterHook = /*#__PURE__*/function (DataRouterHook) {
  DataRouterHook["UseBlocker"] = "useBlocker";
  DataRouterHook["UseRevalidator"] = "useRevalidator";
  DataRouterHook["UseNavigateStable"] = "useNavigate";
  return DataRouterHook;
}(DataRouterHook || {});
var DataRouterStateHook = /*#__PURE__*/function (DataRouterStateHook) {
  DataRouterStateHook["UseBlocker"] = "useBlocker";
  DataRouterStateHook["UseLoaderData"] = "useLoaderData";
  DataRouterStateHook["UseActionData"] = "useActionData";
  DataRouterStateHook["UseRouteError"] = "useRouteError";
  DataRouterStateHook["UseNavigation"] = "useNavigation";
  DataRouterStateHook["UseRouteLoaderData"] = "useRouteLoaderData";
  DataRouterStateHook["UseMatches"] = "useMatches";
  DataRouterStateHook["UseRevalidator"] = "useRevalidator";
  DataRouterStateHook["UseNavigateStable"] = "useNavigate";
  DataRouterStateHook["UseRouteId"] = "useRouteId";
  return DataRouterStateHook;
}(DataRouterStateHook || {});
function getDataRouterConsoleError(hookName) {
  return hookName + " must be used within a data router.  See https://reactrouter.com/v6/routers/picking-a-router.";
}
function useDataRouterContext(hookName) {
  let ctx = external_React_namespaceObject.useContext(DataRouterContext);
  !ctx ?  false ? 0 : invariant(false) : void 0;
  return ctx;
}
function useDataRouterState(hookName) {
  let state = external_React_namespaceObject.useContext(DataRouterStateContext);
  !state ?  false ? 0 : invariant(false) : void 0;
  return state;
}
function useRouteContext(hookName) {
  let route = external_React_namespaceObject.useContext(RouteContext);
  !route ?  false ? 0 : invariant(false) : void 0;
  return route;
}

// Internal version with hookName-aware debugging
function useCurrentRouteId(hookName) {
  let route = useRouteContext(hookName);
  let thisRoute = route.matches[route.matches.length - 1];
  !thisRoute.route.id ?  false ? 0 : invariant(false) : void 0;
  return thisRoute.route.id;
}

/**
 * Returns the ID for the nearest contextual route
 */
function useRouteId() {
  return useCurrentRouteId(DataRouterStateHook.UseRouteId);
}

/**
 * Returns the current navigation, defaulting to an "idle" navigation when
 * no navigation is in progress
 */
function useNavigation() {
  let state = useDataRouterState(DataRouterStateHook.UseNavigation);
  return state.navigation;
}

/**
 * Returns a revalidate function for manually triggering revalidation, as well
 * as the current state of any manual revalidations
 */
function useRevalidator() {
  let dataRouterContext = useDataRouterContext(DataRouterHook.UseRevalidator);
  let state = useDataRouterState(DataRouterStateHook.UseRevalidator);
  return dist_React.useMemo(() => ({
    revalidate: dataRouterContext.router.revalidate,
    state: state.revalidation
  }), [dataRouterContext.router.revalidate, state.revalidation]);
}

/**
 * Returns the active route matches, useful for accessing loaderData for
 * parent/child routes or the route "handle" property
 */
function useMatches() {
  let {
    matches,
    loaderData
  } = useDataRouterState(DataRouterStateHook.UseMatches);
  return dist_React.useMemo(() => matches.map(m => UNSAFE_convertRouteMatchToUiMatch(m, loaderData)), [matches, loaderData]);
}

/**
 * Returns the loader data for the nearest ancestor Route loader
 */
function useLoaderData() {
  let state = useDataRouterState(DataRouterStateHook.UseLoaderData);
  let routeId = useCurrentRouteId(DataRouterStateHook.UseLoaderData);
  if (state.errors && state.errors[routeId] != null) {
    console.error("You cannot `useLoaderData` in an errorElement (routeId: " + routeId + ")");
    return undefined;
  }
  return state.loaderData[routeId];
}

/**
 * Returns the loaderData for the given routeId
 */
function useRouteLoaderData(routeId) {
  let state = useDataRouterState(DataRouterStateHook.UseRouteLoaderData);
  return state.loaderData[routeId];
}

/**
 * Returns the action data for the nearest ancestor Route action
 */
function useActionData() {
  let state = useDataRouterState(DataRouterStateHook.UseActionData);
  let routeId = useCurrentRouteId(DataRouterStateHook.UseLoaderData);
  return state.actionData ? state.actionData[routeId] : undefined;
}

/**
 * Returns the nearest ancestor Route error, which could be a loader/action
 * error or a render error.  This is intended to be called from your
 * ErrorBoundary/errorElement to display a proper error message.
 */
function useRouteError() {
  var _state$errors;
  let error = external_React_namespaceObject.useContext(RouteErrorContext);
  let state = useDataRouterState(DataRouterStateHook.UseRouteError);
  let routeId = useCurrentRouteId(DataRouterStateHook.UseRouteError);

  // If this was a render error, we put it in a RouteError context inside
  // of RenderErrorBoundary
  if (error !== undefined) {
    return error;
  }

  // Otherwise look for errors from our data router state
  return (_state$errors = state.errors) == null ? void 0 : _state$errors[routeId];
}

/**
 * Returns the happy-path data from the nearest ancestor `<Await />` value
 */
function useAsyncValue() {
  let value = dist_React.useContext(AwaitContext);
  return value == null ? void 0 : value._data;
}

/**
 * Returns the error from the nearest ancestor `<Await />` value
 */
function useAsyncError() {
  let value = dist_React.useContext(AwaitContext);
  return value == null ? void 0 : value._error;
}
let blockerId = 0;

/**
 * Allow the application to block navigations within the SPA and present the
 * user a confirmation dialog to confirm the navigation.  Mostly used to avoid
 * using half-filled form data.  This does not handle hard-reloads or
 * cross-origin navigations.
 */
function useBlocker(shouldBlock) {
  let {
    router,
    basename
  } = useDataRouterContext(DataRouterHook.UseBlocker);
  let state = useDataRouterState(DataRouterStateHook.UseBlocker);
  let [blockerKey, setBlockerKey] = dist_React.useState("");
  let blockerFunction = dist_React.useCallback(arg => {
    if (typeof shouldBlock !== "function") {
      return !!shouldBlock;
    }
    if (basename === "/") {
      return shouldBlock(arg);
    }

    // If they provided us a function and we've got an active basename, strip
    // it from the locations we expose to the user to match the behavior of
    // useLocation
    let {
      currentLocation,
      nextLocation,
      historyAction
    } = arg;
    return shouldBlock({
      currentLocation: dist_extends({}, currentLocation, {
        pathname: dist_stripBasename(currentLocation.pathname, basename) || currentLocation.pathname
      }),
      nextLocation: dist_extends({}, nextLocation, {
        pathname: dist_stripBasename(nextLocation.pathname, basename) || nextLocation.pathname
      }),
      historyAction
    });
  }, [basename, shouldBlock]);

  // This effect is in charge of blocker key assignment and deletion (which is
  // tightly coupled to the key)
  dist_React.useEffect(() => {
    let key = String(++blockerId);
    setBlockerKey(key);
    return () => router.deleteBlocker(key);
  }, [router]);

  // This effect handles assigning the blockerFunction.  This is to handle
  // unstable blocker function identities, and happens only after the prior
  // effect so we don't get an orphaned blockerFunction in the router with a
  // key of "".  Until then we just have the IDLE_BLOCKER.
  dist_React.useEffect(() => {
    if (blockerKey !== "") {
      router.getBlocker(blockerKey, blockerFunction);
    }
  }, [router, blockerKey, blockerFunction]);

  // Prefer the blocker from `state` not `router.state` since DataRouterContext
  // is memoized so this ensures we update on blocker state updates
  return blockerKey && state.blockers.has(blockerKey) ? state.blockers.get(blockerKey) : dist_IDLE_BLOCKER;
}

/**
 * Stable version of useNavigate that is used when we are in the context of
 * a RouterProvider.
 */
function useNavigateStable() {
  let {
    router
  } = useDataRouterContext(DataRouterHook.UseNavigateStable);
  let id = useCurrentRouteId(DataRouterStateHook.UseNavigateStable);
  let activeRef = external_React_namespaceObject.useRef(false);
  useIsomorphicLayoutEffect(() => {
    activeRef.current = true;
  });
  let navigate = external_React_namespaceObject.useCallback(function (to, options) {
    if (options === void 0) {
      options = {};
    }
     false ? 0 : void 0;

    // Short circuit here since if this happens on first render the navigate
    // is useless because we haven't wired up our router subscriber yet
    if (!activeRef.current) return;
    if (typeof to === "number") {
      router.navigate(to);
    } else {
      router.navigate(to, dist_extends({
        fromRouteId: id
      }, options));
    }
  }, [router, id]);
  return navigate;
}
const alreadyWarned$1 = {};
function warningOnce(key, cond, message) {
  if (!cond && !alreadyWarned$1[key]) {
    alreadyWarned$1[key] = true;
     false ? 0 : void 0;
  }
}

const alreadyWarned = (/* unused pure expression or super */ null && ({}));
function warnOnce(key, message) {
  if (false) // removed by dead control flow
{}
}
const logDeprecation = (flag, msg, link) => warnOnce(flag, "\u26A0\uFE0F React Router Future Flag Warning: " + msg + ". " + ("You can use the `" + flag + "` future flag to opt-in early. ") + ("For more information, see " + link + "."));
function logV6DeprecationWarnings(renderFuture, routerFuture) {
  if ((renderFuture == null ? void 0 : renderFuture.v7_startTransition) === undefined) {
    logDeprecation("v7_startTransition", "React Router will begin wrapping state updates in `React.startTransition` in v7", "https://reactrouter.com/v6/upgrading/future#v7_starttransition");
  }
  if ((renderFuture == null ? void 0 : renderFuture.v7_relativeSplatPath) === undefined && (!routerFuture || routerFuture.v7_relativeSplatPath === undefined)) {
    logDeprecation("v7_relativeSplatPath", "Relative route resolution within Splat routes is changing in v7", "https://reactrouter.com/v6/upgrading/future#v7_relativesplatpath");
  }
  if (routerFuture) {
    if (routerFuture.v7_fetcherPersist === undefined) {
      logDeprecation("v7_fetcherPersist", "The persistence behavior of fetchers is changing in v7", "https://reactrouter.com/v6/upgrading/future#v7_fetcherpersist");
    }
    if (routerFuture.v7_normalizeFormMethod === undefined) {
      logDeprecation("v7_normalizeFormMethod", "Casing of `formMethod` fields is being normalized to uppercase in v7", "https://reactrouter.com/v6/upgrading/future#v7_normalizeformmethod");
    }
    if (routerFuture.v7_partialHydration === undefined) {
      logDeprecation("v7_partialHydration", "`RouterProvider` hydration behavior is changing in v7", "https://reactrouter.com/v6/upgrading/future#v7_partialhydration");
    }
    if (routerFuture.v7_skipActionErrorRevalidation === undefined) {
      logDeprecation("v7_skipActionErrorRevalidation", "The revalidation behavior after 4xx/5xx `action` responses is changing in v7", "https://reactrouter.com/v6/upgrading/future#v7_skipactionerrorrevalidation");
    }
  }
}

/**
  Webpack + React 17 fails to compile on any of the following because webpack
  complains that `startTransition` doesn't exist in `React`:
  * import { startTransition } from "react"
  * import * as React from from "react";
    "startTransition" in React ? React.startTransition(() => setState()) : setState()
  * import * as React from from "react";
    "startTransition" in React ? React["startTransition"](() => setState()) : setState()

  Moving it to a constant such as the following solves the Webpack/React 17 issue:
  * import * as React from from "react";
    const START_TRANSITION = "startTransition";
    START_TRANSITION in React ? React[START_TRANSITION](() => setState()) : setState()

  However, that introduces webpack/terser minification issues in production builds
  in React 18 where minification/obfuscation ends up removing the call of
  React.startTransition entirely from the first half of the ternary.  Grabbing
  this exported reference once up front resolves that issue.

  See https://github.com/remix-run/react-router/issues/10579
*/
const START_TRANSITION = "startTransition";
const startTransitionImpl = external_React_namespaceObject[START_TRANSITION];

/**
 * Given a Remix Router instance, render the appropriate UI
 */
function RouterProvider(_ref) {
  let {
    fallbackElement,
    router,
    future
  } = _ref;
  let [state, setStateImpl] = dist_React.useState(router.state);
  let {
    v7_startTransition
  } = future || {};
  let setState = dist_React.useCallback(newState => {
    if (v7_startTransition && startTransitionImpl) {
      startTransitionImpl(() => setStateImpl(newState));
    } else {
      setStateImpl(newState);
    }
  }, [setStateImpl, v7_startTransition]);

  // Need to use a layout effect here so we are subscribed early enough to
  // pick up on any render-driven redirects/navigations (useEffect/<Navigate>)
  dist_React.useLayoutEffect(() => router.subscribe(setState), [router, setState]);
  dist_React.useEffect(() => {
     false ? 0 : void 0;
    // Only log this once on initial mount
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  let navigator = dist_React.useMemo(() => {
    return {
      createHref: router.createHref,
      encodeLocation: router.encodeLocation,
      go: n => router.navigate(n),
      push: (to, state, opts) => router.navigate(to, {
        state,
        preventScrollReset: opts == null ? void 0 : opts.preventScrollReset
      }),
      replace: (to, state, opts) => router.navigate(to, {
        replace: true,
        state,
        preventScrollReset: opts == null ? void 0 : opts.preventScrollReset
      })
    };
  }, [router]);
  let basename = router.basename || "/";
  let dataRouterContext = dist_React.useMemo(() => ({
    router,
    navigator,
    static: false,
    basename
  }), [router, navigator, basename]);
  dist_React.useEffect(() => logV6DeprecationWarnings(future, router.future), [router, future]);

  // The fragment and {null} here are important!  We need them to keep React 18's
  // useId happy when we are server-rendering since we may have a <script> here
  // containing the hydrated server-side staticContext (from StaticRouterProvider).
  // useId relies on the component tree structure to generate deterministic id's
  // so we need to ensure it remains the same on the client even though
  // we don't need the <script> tag
  return /*#__PURE__*/dist_React.createElement(dist_React.Fragment, null, /*#__PURE__*/dist_React.createElement(DataRouterContext.Provider, {
    value: dataRouterContext
  }, /*#__PURE__*/dist_React.createElement(DataRouterStateContext.Provider, {
    value: state
  }, /*#__PURE__*/dist_React.createElement(Router, {
    basename: basename,
    location: state.location,
    navigationType: state.historyAction,
    navigator: navigator,
    future: {
      v7_relativeSplatPath: router.future.v7_relativeSplatPath
    }
  }, state.initialized || router.future.v7_partialHydration ? /*#__PURE__*/dist_React.createElement(DataRoutes, {
    routes: router.routes,
    future: router.future,
    state: state
  }) : fallbackElement))), null);
}
function DataRoutes(_ref2) {
  let {
    routes,
    future,
    state
  } = _ref2;
  return useRoutesImpl(routes, undefined, state, future);
}
/**
 * A `<Router>` that stores all entries in memory.
 *
 * @see https://reactrouter.com/v6/router-components/memory-router
 */
function MemoryRouter(_ref3) {
  let {
    basename,
    children,
    initialEntries,
    initialIndex,
    future
  } = _ref3;
  let historyRef = dist_React.useRef();
  if (historyRef.current == null) {
    historyRef.current = dist_createMemoryHistory({
      initialEntries,
      initialIndex,
      v5Compat: true
    });
  }
  let history = historyRef.current;
  let [state, setStateImpl] = dist_React.useState({
    action: history.action,
    location: history.location
  });
  let {
    v7_startTransition
  } = future || {};
  let setState = dist_React.useCallback(newState => {
    v7_startTransition && startTransitionImpl ? startTransitionImpl(() => setStateImpl(newState)) : setStateImpl(newState);
  }, [setStateImpl, v7_startTransition]);
  dist_React.useLayoutEffect(() => history.listen(setState), [history, setState]);
  dist_React.useEffect(() => logV6DeprecationWarnings(future), [future]);
  return /*#__PURE__*/dist_React.createElement(Router, {
    basename: basename,
    children: children,
    location: state.location,
    navigationType: state.action,
    navigator: history,
    future: future
  });
}
/**
 * Changes the current location.
 *
 * Note: This API is mostly useful in React.Component subclasses that are not
 * able to use hooks. In functional components, we recommend you use the
 * `useNavigate` hook instead.
 *
 * @see https://reactrouter.com/v6/components/navigate
 */
function Navigate(_ref4) {
  let {
    to,
    replace,
    state,
    relative
  } = _ref4;
  !useInRouterContext() ?  false ? 0 : UNSAFE_invariant(false) : void 0;
  let {
    future,
    static: isStatic
  } = dist_React.useContext(NavigationContext);
   false ? 0 : void 0;
  let {
    matches
  } = dist_React.useContext(RouteContext);
  let {
    pathname: locationPathname
  } = useLocation();
  let navigate = useNavigate();

  // Resolve the path outside of the effect so that when effects run twice in
  // StrictMode they navigate to the same place
  let path = dist_resolveTo(to, UNSAFE_getResolveToMatches(matches, future.v7_relativeSplatPath), locationPathname, relative === "path");
  let jsonPath = JSON.stringify(path);
  dist_React.useEffect(() => navigate(JSON.parse(jsonPath), {
    replace,
    state,
    relative
  }), [navigate, jsonPath, relative, replace, state]);
  return null;
}
/**
 * Renders the child route's element, if there is one.
 *
 * @see https://reactrouter.com/v6/components/outlet
 */
function Outlet(props) {
  return useOutlet(props.context);
}
/**
 * Declares an element that should be rendered at a certain URL path.
 *
 * @see https://reactrouter.com/v6/components/route
 */
function Route(_props) {
   false ? 0 : UNSAFE_invariant(false) ;
}
/**
 * Provides location context for the rest of the app.
 *
 * Note: You usually won't render a `<Router>` directly. Instead, you'll render a
 * router that is more specific to your environment such as a `<BrowserRouter>`
 * in web browsers or a `<StaticRouter>` for server rendering.
 *
 * @see https://reactrouter.com/v6/router-components/router
 */
function Router(_ref5) {
  let {
    basename: basenameProp = "/",
    children = null,
    location: locationProp,
    navigationType = Action.Pop,
    navigator,
    static: staticProp = false,
    future
  } = _ref5;
  !!useInRouterContext() ?  false ? 0 : invariant(false) : void 0;

  // Preserve trailing slashes on basename, so we can let the user control
  // the enforcement of trailing slashes throughout the app
  let basename = basenameProp.replace(/^\/*/, "/");
  let navigationContext = external_React_namespaceObject.useMemo(() => ({
    basename,
    navigator,
    static: staticProp,
    future: dist_extends({
      v7_relativeSplatPath: false
    }, future)
  }), [basename, future, navigator, staticProp]);
  if (typeof locationProp === "string") {
    locationProp = parsePath(locationProp);
  }
  let {
    pathname = "/",
    search = "",
    hash = "",
    state = null,
    key = "default"
  } = locationProp;
  let locationContext = external_React_namespaceObject.useMemo(() => {
    let trailingPathname = stripBasename(pathname, basename);
    if (trailingPathname == null) {
      return null;
    }
    return {
      location: {
        pathname: trailingPathname,
        search,
        hash,
        state,
        key
      },
      navigationType
    };
  }, [basename, pathname, search, hash, state, key, navigationType]);
   false ? 0 : void 0;
  if (locationContext == null) {
    return null;
  }
  return /*#__PURE__*/external_React_namespaceObject.createElement(NavigationContext.Provider, {
    value: navigationContext
  }, /*#__PURE__*/external_React_namespaceObject.createElement(LocationContext.Provider, {
    children: children,
    value: locationContext
  }));
}
/**
 * A container for a nested tree of `<Route>` elements that renders the branch
 * that best matches the current location.
 *
 * @see https://reactrouter.com/v6/components/routes
 */
function Routes(_ref6) {
  let {
    children,
    location
  } = _ref6;
  return useRoutes(createRoutesFromChildren(children), location);
}
/**
 * Component to use for rendering lazily loaded data from returning defer()
 * in a loader function
 */
function Await(_ref7) {
  let {
    children,
    errorElement,
    resolve
  } = _ref7;
  return /*#__PURE__*/dist_React.createElement(AwaitErrorBoundary, {
    resolve: resolve,
    errorElement: errorElement
  }, /*#__PURE__*/dist_React.createElement(ResolveAwait, null, children));
}
var AwaitRenderStatus = /*#__PURE__*/function (AwaitRenderStatus) {
  AwaitRenderStatus[AwaitRenderStatus["pending"] = 0] = "pending";
  AwaitRenderStatus[AwaitRenderStatus["success"] = 1] = "success";
  AwaitRenderStatus[AwaitRenderStatus["error"] = 2] = "error";
  return AwaitRenderStatus;
}(AwaitRenderStatus || {});
const neverSettledPromise = new Promise(() => {});
class AwaitErrorBoundary extends external_React_namespaceObject.Component {
  constructor(props) {
    super(props);
    this.state = {
      error: null
    };
  }
  static getDerivedStateFromError(error) {
    return {
      error
    };
  }
  componentDidCatch(error, errorInfo) {
    console.error("<Await> caught the following error during render", error, errorInfo);
  }
  render() {
    let {
      children,
      errorElement,
      resolve
    } = this.props;
    let promise = null;
    let status = AwaitRenderStatus.pending;
    if (!(resolve instanceof Promise)) {
      // Didn't get a promise - provide as a resolved promise
      status = AwaitRenderStatus.success;
      promise = Promise.resolve();
      Object.defineProperty(promise, "_tracked", {
        get: () => true
      });
      Object.defineProperty(promise, "_data", {
        get: () => resolve
      });
    } else if (this.state.error) {
      // Caught a render error, provide it as a rejected promise
      status = AwaitRenderStatus.error;
      let renderError = this.state.error;
      promise = Promise.reject().catch(() => {}); // Avoid unhandled rejection warnings
      Object.defineProperty(promise, "_tracked", {
        get: () => true
      });
      Object.defineProperty(promise, "_error", {
        get: () => renderError
      });
    } else if (resolve._tracked) {
      // Already tracked promise - check contents
      promise = resolve;
      status = "_error" in promise ? AwaitRenderStatus.error : "_data" in promise ? AwaitRenderStatus.success : AwaitRenderStatus.pending;
    } else {
      // Raw (untracked) promise - track it
      status = AwaitRenderStatus.pending;
      Object.defineProperty(resolve, "_tracked", {
        get: () => true
      });
      promise = resolve.then(data => Object.defineProperty(resolve, "_data", {
        get: () => data
      }), error => Object.defineProperty(resolve, "_error", {
        get: () => error
      }));
    }
    if (status === AwaitRenderStatus.error && promise._error instanceof AbortedDeferredError) {
      // Freeze the UI by throwing a never resolved promise
      throw neverSettledPromise;
    }
    if (status === AwaitRenderStatus.error && !errorElement) {
      // No errorElement, throw to the nearest route-level error boundary
      throw promise._error;
    }
    if (status === AwaitRenderStatus.error) {
      // Render via our errorElement
      return /*#__PURE__*/external_React_namespaceObject.createElement(AwaitContext.Provider, {
        value: promise,
        children: errorElement
      });
    }
    if (status === AwaitRenderStatus.success) {
      // Render children with resolved value
      return /*#__PURE__*/external_React_namespaceObject.createElement(AwaitContext.Provider, {
        value: promise,
        children: children
      });
    }

    // Throw to the suspense boundary
    throw promise;
  }
}

/**
 * @private
 * Indirection to leverage useAsyncValue for a render-prop API on `<Await>`
 */
function ResolveAwait(_ref8) {
  let {
    children
  } = _ref8;
  let data = useAsyncValue();
  let toRender = typeof children === "function" ? children(data) : children;
  return /*#__PURE__*/dist_React.createElement(dist_React.Fragment, null, toRender);
}

///////////////////////////////////////////////////////////////////////////////
// UTILS
///////////////////////////////////////////////////////////////////////////////

/**
 * Creates a route config from a React "children" object, which is usually
 * either a `<Route>` element or an array of them. Used internally by
 * `<Routes>` to create a route config from its children.
 *
 * @see https://reactrouter.com/v6/utils/create-routes-from-children
 */
function createRoutesFromChildren(children, parentPath) {
  if (parentPath === void 0) {
    parentPath = [];
  }
  let routes = [];
  dist_React.Children.forEach(children, (element, index) => {
    if (! /*#__PURE__*/dist_React.isValidElement(element)) {
      // Ignore non-elements. This allows people to more easily inline
      // conditionals in their route config.
      return;
    }
    let treePath = [...parentPath, index];
    if (element.type === dist_React.Fragment) {
      // Transparently support React.Fragment and its children.
      routes.push.apply(routes, createRoutesFromChildren(element.props.children, treePath));
      return;
    }
    !(element.type === Route) ?  false ? 0 : UNSAFE_invariant(false) : void 0;
    !(!element.props.index || !element.props.children) ?  false ? 0 : UNSAFE_invariant(false) : void 0;
    let route = {
      id: element.props.id || treePath.join("-"),
      caseSensitive: element.props.caseSensitive,
      element: element.props.element,
      Component: element.props.Component,
      index: element.props.index,
      path: element.props.path,
      loader: element.props.loader,
      action: element.props.action,
      errorElement: element.props.errorElement,
      ErrorBoundary: element.props.ErrorBoundary,
      hasErrorBoundary: element.props.ErrorBoundary != null || element.props.errorElement != null,
      shouldRevalidate: element.props.shouldRevalidate,
      handle: element.props.handle,
      lazy: element.props.lazy
    };
    if (element.props.children) {
      route.children = createRoutesFromChildren(element.props.children, treePath);
    }
    routes.push(route);
  });
  return routes;
}

/**
 * Renders the result of `matchRoutes()` into a React element.
 */
function renderMatches(matches) {
  return _renderMatches(matches);
}

function mapRouteProperties(route) {
  let updates = {
    // Note: this check also occurs in createRoutesFromChildren so update
    // there if you change this -- please and thank you!
    hasErrorBoundary: route.ErrorBoundary != null || route.errorElement != null
  };
  if (route.Component) {
    if (false) // removed by dead control flow
{}
    Object.assign(updates, {
      element: /*#__PURE__*/external_React_namespaceObject.createElement(route.Component),
      Component: undefined
    });
  }
  if (route.HydrateFallback) {
    if (false) // removed by dead control flow
{}
    Object.assign(updates, {
      hydrateFallbackElement: /*#__PURE__*/external_React_namespaceObject.createElement(route.HydrateFallback),
      HydrateFallback: undefined
    });
  }
  if (route.ErrorBoundary) {
    if (false) // removed by dead control flow
{}
    Object.assign(updates, {
      errorElement: /*#__PURE__*/external_React_namespaceObject.createElement(route.ErrorBoundary),
      ErrorBoundary: undefined
    });
  }
  return updates;
}
function createMemoryRouter(routes, opts) {
  return dist_createRouter({
    basename: opts == null ? void 0 : opts.basename,
    future: dist_extends({}, opts == null ? void 0 : opts.future, {
      v7_prependBasename: true
    }),
    history: dist_createMemoryHistory({
      initialEntries: opts == null ? void 0 : opts.initialEntries,
      initialIndex: opts == null ? void 0 : opts.initialIndex
    }),
    hydrationData: opts == null ? void 0 : opts.hydrationData,
    routes,
    mapRouteProperties,
    dataStrategy: opts == null ? void 0 : opts.dataStrategy,
    patchRoutesOnNavigation: opts == null ? void 0 : opts.patchRoutesOnNavigation
  }).initialize();
}


//# sourceMappingURL=index.js.map

;// external "ReactDOM"
const external_ReactDOM_namespaceObject = ReactDOM;
;// ./node_modules/react-router-dom/dist/index.js
/* unused harmony import specifier */ var react_router_dom_dist_React;
/* unused harmony import specifier */ var UNSAFE_mapRouteProperties;
/* unused harmony import specifier */ var UNSAFE_logV6DeprecationWarnings;
/* unused harmony import specifier */ var dist_Router;
/* unused harmony import specifier */ var UNSAFE_NavigationContext;
/* unused harmony import specifier */ var dist_useHref;
/* unused harmony import specifier */ var dist_useResolvedPath;
/* unused harmony import specifier */ var dist_useLocation;
/* unused harmony import specifier */ var UNSAFE_DataRouterStateContext;
/* unused harmony import specifier */ var UNSAFE_DataRouterContext;
/* unused harmony import specifier */ var dist_useNavigate;
/* unused harmony import specifier */ var UNSAFE_useRouteId;
/* unused harmony import specifier */ var UNSAFE_RouteContext;
/* unused harmony import specifier */ var dist_useMatches;
/* unused harmony import specifier */ var dist_useNavigation;
/* unused harmony import specifier */ var dist_useBlocker;
/* unused harmony import specifier */ var dist_createPath;
/* unused harmony import specifier */ var react_router_dom_dist_stripBasename;
/* unused harmony import specifier */ var react_router_dom_dist_createRouter;
/* unused harmony import specifier */ var dist_createBrowserHistory;
/* unused harmony import specifier */ var dist_createHashHistory;
/* unused harmony import specifier */ var dist_UNSAFE_invariant;
/* unused harmony import specifier */ var react_router_dom_dist_joinPaths;
/* unused harmony import specifier */ var dist_IDLE_FETCHER;
/* unused harmony import specifier */ var react_router_dom_dist_matchPath;
/**
 * React Router DOM v6.30.4
 *
 * Copyright (c) Remix Software Inc.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE.md file in the root directory of this source tree.
 *
 * @license MIT
 */







function react_router_dom_dist_extends() {
  return react_router_dom_dist_extends = Object.assign ? Object.assign.bind() : function (n) {
    for (var e = 1; e < arguments.length; e++) {
      var t = arguments[e];
      for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]);
    }
    return n;
  }, react_router_dom_dist_extends.apply(null, arguments);
}
function _objectWithoutPropertiesLoose(r, e) {
  if (null == r) return {};
  var t = {};
  for (var n in r) if ({}.hasOwnProperty.call(r, n)) {
    if (-1 !== e.indexOf(n)) continue;
    t[n] = r[n];
  }
  return t;
}

const defaultMethod = "get";
const defaultEncType = "application/x-www-form-urlencoded";
function isHtmlElement(object) {
  return object != null && typeof object.tagName === "string";
}
function isButtonElement(object) {
  return isHtmlElement(object) && object.tagName.toLowerCase() === "button";
}
function isFormElement(object) {
  return isHtmlElement(object) && object.tagName.toLowerCase() === "form";
}
function isInputElement(object) {
  return isHtmlElement(object) && object.tagName.toLowerCase() === "input";
}
function isModifiedEvent(event) {
  return !!(event.metaKey || event.altKey || event.ctrlKey || event.shiftKey);
}
function shouldProcessLinkClick(event, target) {
  return event.button === 0 && (
  // Ignore everything but left clicks
  !target || target === "_self") &&
  // Let browser handle "target=_blank" etc.
  !isModifiedEvent(event) // Ignore clicks with modifier keys
;
}
/**
 * Creates a URLSearchParams object using the given initializer.
 *
 * This is identical to `new URLSearchParams(init)` except it also
 * supports arrays as values in the object form of the initializer
 * instead of just strings. This is convenient when you need multiple
 * values for a given key, but don't want to use an array initializer.
 *
 * For example, instead of:
 *
 *   let searchParams = new URLSearchParams([
 *     ['sort', 'name'],
 *     ['sort', 'price']
 *   ]);
 *
 * you can do:
 *
 *   let searchParams = createSearchParams({
 *     sort: ['name', 'price']
 *   });
 */
function createSearchParams(init) {
  if (init === void 0) {
    init = "";
  }
  return new URLSearchParams(typeof init === "string" || Array.isArray(init) || init instanceof URLSearchParams ? init : Object.keys(init).reduce((memo, key) => {
    let value = init[key];
    return memo.concat(Array.isArray(value) ? value.map(v => [key, v]) : [[key, value]]);
  }, []));
}
function getSearchParamsForLocation(locationSearch, defaultSearchParams) {
  let searchParams = createSearchParams(locationSearch);
  if (defaultSearchParams) {
    // Use `defaultSearchParams.forEach(...)` here instead of iterating of
    // `defaultSearchParams.keys()` to work-around a bug in Firefox related to
    // web extensions. Relevant Bugzilla tickets:
    // https://bugzilla.mozilla.org/show_bug.cgi?id=1414602
    // https://bugzilla.mozilla.org/show_bug.cgi?id=1023984
    defaultSearchParams.forEach((_, key) => {
      if (!searchParams.has(key)) {
        defaultSearchParams.getAll(key).forEach(value => {
          searchParams.append(key, value);
        });
      }
    });
  }
  return searchParams;
}
// One-time check for submitter support
let _formDataSupportsSubmitter = null;
function isFormDataSubmitterSupported() {
  if (_formDataSupportsSubmitter === null) {
    try {
      new FormData(document.createElement("form"),
      // @ts-expect-error if FormData supports the submitter parameter, this will throw
      0);
      _formDataSupportsSubmitter = false;
    } catch (e) {
      _formDataSupportsSubmitter = true;
    }
  }
  return _formDataSupportsSubmitter;
}
const supportedFormEncTypes = new Set(["application/x-www-form-urlencoded", "multipart/form-data", "text/plain"]);
function getFormEncType(encType) {
  if (encType != null && !supportedFormEncTypes.has(encType)) {
     false ? 0 : void 0;
    return null;
  }
  return encType;
}
function getFormSubmissionInfo(target, basename) {
  let method;
  let action;
  let encType;
  let formData;
  let body;
  if (isFormElement(target)) {
    // When grabbing the action from the element, it will have had the basename
    // prefixed to ensure non-JS scenarios work, so strip it since we'll
    // re-prefix in the router
    let attr = target.getAttribute("action");
    action = attr ? react_router_dom_dist_stripBasename(attr, basename) : null;
    method = target.getAttribute("method") || defaultMethod;
    encType = getFormEncType(target.getAttribute("enctype")) || defaultEncType;
    formData = new FormData(target);
  } else if (isButtonElement(target) || isInputElement(target) && (target.type === "submit" || target.type === "image")) {
    let form = target.form;
    if (form == null) {
      throw new Error("Cannot submit a <button> or <input type=\"submit\"> without a <form>");
    }
    // <button>/<input type="submit"> may override attributes of <form>
    // When grabbing the action from the element, it will have had the basename
    // prefixed to ensure non-JS scenarios work, so strip it since we'll
    // re-prefix in the router
    let attr = target.getAttribute("formaction") || form.getAttribute("action");
    action = attr ? react_router_dom_dist_stripBasename(attr, basename) : null;
    method = target.getAttribute("formmethod") || form.getAttribute("method") || defaultMethod;
    encType = getFormEncType(target.getAttribute("formenctype")) || getFormEncType(form.getAttribute("enctype")) || defaultEncType;
    // Build a FormData object populated from a form and submitter
    formData = new FormData(form, target);
    // If this browser doesn't support the `FormData(el, submitter)` format,
    // then tack on the submitter value at the end.  This is a lightweight
    // solution that is not 100% spec compliant.  For complete support in older
    // browsers, consider using the `formdata-submitter-polyfill` package
    if (!isFormDataSubmitterSupported()) {
      let {
        name,
        type,
        value
      } = target;
      if (type === "image") {
        let prefix = name ? name + "." : "";
        formData.append(prefix + "x", "0");
        formData.append(prefix + "y", "0");
      } else if (name) {
        formData.append(name, value);
      }
    }
  } else if (isHtmlElement(target)) {
    throw new Error("Cannot submit element that is not <form>, <button>, or " + "<input type=\"submit|image\">");
  } else {
    method = defaultMethod;
    action = null;
    encType = defaultEncType;
    body = target;
  }
  // Send body for <Form encType="text/plain" so we encode it into text
  if (formData && encType === "text/plain") {
    body = formData;
    formData = undefined;
  }
  return {
    action,
    method: method.toLowerCase(),
    encType,
    formData,
    body
  };
}

const _excluded = (/* unused pure expression or super */ null && (["onClick", "relative", "reloadDocument", "replace", "state", "target", "to", "preventScrollReset", "viewTransition"])),
  _excluded2 = (/* unused pure expression or super */ null && (["aria-current", "caseSensitive", "className", "end", "style", "to", "viewTransition", "children"])),
  _excluded3 = (/* unused pure expression or super */ null && (["fetcherKey", "navigate", "reloadDocument", "replace", "state", "method", "action", "onSubmit", "relative", "preventScrollReset", "viewTransition"]));
// HEY YOU! DON'T TOUCH THIS VARIABLE!
//
// It is replaced with the proper version at build time via a babel plugin in
// the rollup config.
//
// Export a global property onto the window for React Router detection by the
// Core Web Vitals Technology Report.  This way they can configure the `wappalyzer`
// to detect and properly classify live websites as being built with React Router:
// https://github.com/HTTPArchive/wappalyzer/blob/main/src/technologies/r.json
const REACT_ROUTER_VERSION = "6";
try {
  window.__reactRouterVersion = REACT_ROUTER_VERSION;
} catch (e) {
  // no-op
}
function createBrowserRouter(routes, opts) {
  return react_router_dom_dist_createRouter({
    basename: opts == null ? void 0 : opts.basename,
    future: react_router_dom_dist_extends({}, opts == null ? void 0 : opts.future, {
      v7_prependBasename: true
    }),
    history: dist_createBrowserHistory({
      window: opts == null ? void 0 : opts.window
    }),
    hydrationData: (opts == null ? void 0 : opts.hydrationData) || parseHydrationData(),
    routes,
    mapRouteProperties: UNSAFE_mapRouteProperties,
    dataStrategy: opts == null ? void 0 : opts.dataStrategy,
    patchRoutesOnNavigation: opts == null ? void 0 : opts.patchRoutesOnNavigation,
    window: opts == null ? void 0 : opts.window
  }).initialize();
}
function createHashRouter(routes, opts) {
  return createRouter({
    basename: opts == null ? void 0 : opts.basename,
    future: react_router_dom_dist_extends({}, opts == null ? void 0 : opts.future, {
      v7_prependBasename: true
    }),
    history: createHashHistory({
      window: opts == null ? void 0 : opts.window
    }),
    hydrationData: (opts == null ? void 0 : opts.hydrationData) || parseHydrationData(),
    routes,
    mapRouteProperties: mapRouteProperties,
    dataStrategy: opts == null ? void 0 : opts.dataStrategy,
    patchRoutesOnNavigation: opts == null ? void 0 : opts.patchRoutesOnNavigation,
    window: opts == null ? void 0 : opts.window
  }).initialize();
}
function parseHydrationData() {
  var _window;
  let state = (_window = window) == null ? void 0 : _window.__staticRouterHydrationData;
  if (state && state.errors) {
    state = react_router_dom_dist_extends({}, state, {
      errors: deserializeErrors(state.errors)
    });
  }
  return state;
}
function deserializeErrors(errors) {
  if (!errors) return null;
  let entries = Object.entries(errors);
  let serialized = {};
  for (let [key, val] of entries) {
    // Hey you!  If you change this, please change the corresponding logic in
    // serializeErrors in react-router-dom/server.tsx :)
    if (val && val.__type === "RouteErrorResponse") {
      serialized[key] = new ErrorResponseImpl(val.status, val.statusText, val.data, val.internal === true);
    } else if (val && val.__type === "Error") {
      // Attempt to reconstruct the right type of Error (i.e., ReferenceError)
      if (val.__subType) {
        let ErrorConstructor = window[val.__subType];
        if (typeof ErrorConstructor === "function") {
          try {
            // @ts-expect-error
            let error = new ErrorConstructor(val.message);
            // Wipe away the client-side stack trace.  Nothing to fill it in with
            // because we don't serialize SSR stack traces for security reasons
            error.stack = "";
            serialized[key] = error;
          } catch (e) {
            // no-op - fall through and create a normal Error
          }
        }
      }
      if (serialized[key] == null) {
        let error = new Error(val.message);
        // Wipe away the client-side stack trace.  Nothing to fill it in with
        // because we don't serialize SSR stack traces for security reasons
        error.stack = "";
        serialized[key] = error;
      }
    } else {
      serialized[key] = val;
    }
  }
  return serialized;
}
const ViewTransitionContext = /*#__PURE__*/external_React_namespaceObject.createContext({
  isTransitioning: false
});
if (false) // removed by dead control flow
{}
const FetchersContext = /*#__PURE__*/external_React_namespaceObject.createContext(new Map());
if (false) // removed by dead control flow
{}
//#endregion
////////////////////////////////////////////////////////////////////////////////
//#region Components
////////////////////////////////////////////////////////////////////////////////
/**
  Webpack + React 17 fails to compile on any of the following because webpack
  complains that `startTransition` doesn't exist in `React`:
  * import { startTransition } from "react"
  * import * as React from from "react";
    "startTransition" in React ? React.startTransition(() => setState()) : setState()
  * import * as React from from "react";
    "startTransition" in React ? React["startTransition"](() => setState()) : setState()

  Moving it to a constant such as the following solves the Webpack/React 17 issue:
  * import * as React from from "react";
    const START_TRANSITION = "startTransition";
    START_TRANSITION in React ? React[START_TRANSITION](() => setState()) : setState()

  However, that introduces webpack/terser minification issues in production builds
  in React 18 where minification/obfuscation ends up removing the call of
  React.startTransition entirely from the first half of the ternary.  Grabbing
  this exported reference once up front resolves that issue.

  See https://github.com/remix-run/react-router/issues/10579
*/
const dist_START_TRANSITION = "startTransition";
const dist_startTransitionImpl = external_React_namespaceObject[dist_START_TRANSITION];
const FLUSH_SYNC = "flushSync";
const flushSyncImpl = external_ReactDOM_namespaceObject[FLUSH_SYNC];
const USE_ID = "useId";
const useIdImpl = external_React_namespaceObject[USE_ID];
function startTransitionSafe(cb) {
  if (dist_startTransitionImpl) {
    dist_startTransitionImpl(cb);
  } else {
    cb();
  }
}
function flushSyncSafe(cb) {
  if (flushSyncImpl) {
    flushSyncImpl(cb);
  } else {
    cb();
  }
}
class Deferred {
  constructor() {
    this.status = "pending";
    this.promise = new Promise((resolve, reject) => {
      this.resolve = value => {
        if (this.status === "pending") {
          this.status = "resolved";
          resolve(value);
        }
      };
      this.reject = reason => {
        if (this.status === "pending") {
          this.status = "rejected";
          reject(reason);
        }
      };
    });
  }
}
/**
 * Given a Remix Router instance, render the appropriate UI
 */
function dist_RouterProvider(_ref) {
  let {
    fallbackElement,
    router,
    future
  } = _ref;
  let [state, setStateImpl] = external_React_namespaceObject.useState(router.state);
  let [pendingState, setPendingState] = external_React_namespaceObject.useState();
  let [vtContext, setVtContext] = external_React_namespaceObject.useState({
    isTransitioning: false
  });
  let [renderDfd, setRenderDfd] = external_React_namespaceObject.useState();
  let [transition, setTransition] = external_React_namespaceObject.useState();
  let [interruption, setInterruption] = external_React_namespaceObject.useState();
  let fetcherData = external_React_namespaceObject.useRef(new Map());
  let {
    v7_startTransition
  } = future || {};
  let optInStartTransition = external_React_namespaceObject.useCallback(cb => {
    if (v7_startTransition) {
      startTransitionSafe(cb);
    } else {
      cb();
    }
  }, [v7_startTransition]);
  let setState = external_React_namespaceObject.useCallback((newState, _ref2) => {
    let {
      deletedFetchers,
      flushSync: flushSync,
      viewTransitionOpts: viewTransitionOpts
    } = _ref2;
    newState.fetchers.forEach((fetcher, key) => {
      if (fetcher.data !== undefined) {
        fetcherData.current.set(key, fetcher.data);
      }
    });
    deletedFetchers.forEach(key => fetcherData.current.delete(key));
    let isViewTransitionUnavailable = router.window == null || router.window.document == null || typeof router.window.document.startViewTransition !== "function";
    // If this isn't a view transition or it's not available in this browser,
    // just update and be done with it
    if (!viewTransitionOpts || isViewTransitionUnavailable) {
      if (flushSync) {
        flushSyncSafe(() => setStateImpl(newState));
      } else {
        optInStartTransition(() => setStateImpl(newState));
      }
      return;
    }
    // flushSync + startViewTransition
    if (flushSync) {
      // Flush through the context to mark DOM elements as transition=ing
      flushSyncSafe(() => {
        // Cancel any pending transitions
        if (transition) {
          renderDfd && renderDfd.resolve();
          transition.skipTransition();
        }
        setVtContext({
          isTransitioning: true,
          flushSync: true,
          currentLocation: viewTransitionOpts.currentLocation,
          nextLocation: viewTransitionOpts.nextLocation
        });
      });
      // Update the DOM
      let t = router.window.document.startViewTransition(() => {
        flushSyncSafe(() => setStateImpl(newState));
      });
      // Clean up after the animation completes
      t.finished.finally(() => {
        flushSyncSafe(() => {
          setRenderDfd(undefined);
          setTransition(undefined);
          setPendingState(undefined);
          setVtContext({
            isTransitioning: false
          });
        });
      });
      flushSyncSafe(() => setTransition(t));
      return;
    }
    // startTransition + startViewTransition
    if (transition) {
      // Interrupting an in-progress transition, cancel and let everything flush
      // out, and then kick off a new transition from the interruption state
      renderDfd && renderDfd.resolve();
      transition.skipTransition();
      setInterruption({
        state: newState,
        currentLocation: viewTransitionOpts.currentLocation,
        nextLocation: viewTransitionOpts.nextLocation
      });
    } else {
      // Completed navigation update with opted-in view transitions, let 'er rip
      setPendingState(newState);
      setVtContext({
        isTransitioning: true,
        flushSync: false,
        currentLocation: viewTransitionOpts.currentLocation,
        nextLocation: viewTransitionOpts.nextLocation
      });
    }
  }, [router.window, transition, renderDfd, fetcherData, optInStartTransition]);
  // Need to use a layout effect here so we are subscribed early enough to
  // pick up on any render-driven redirects/navigations (useEffect/<Navigate>)
  external_React_namespaceObject.useLayoutEffect(() => router.subscribe(setState), [router, setState]);
  // When we start a view transition, create a Deferred we can use for the
  // eventual "completed" render
  external_React_namespaceObject.useEffect(() => {
    if (vtContext.isTransitioning && !vtContext.flushSync) {
      setRenderDfd(new Deferred());
    }
  }, [vtContext]);
  // Once the deferred is created, kick off startViewTransition() to update the
  // DOM and then wait on the Deferred to resolve (indicating the DOM update has
  // happened)
  external_React_namespaceObject.useEffect(() => {
    if (renderDfd && pendingState && router.window) {
      let newState = pendingState;
      let renderPromise = renderDfd.promise;
      let transition = router.window.document.startViewTransition(async () => {
        optInStartTransition(() => setStateImpl(newState));
        await renderPromise;
      });
      transition.finished.finally(() => {
        setRenderDfd(undefined);
        setTransition(undefined);
        setPendingState(undefined);
        setVtContext({
          isTransitioning: false
        });
      });
      setTransition(transition);
    }
  }, [optInStartTransition, pendingState, renderDfd, router.window]);
  // When the new location finally renders and is committed to the DOM, this
  // effect will run to resolve the transition
  external_React_namespaceObject.useEffect(() => {
    if (renderDfd && pendingState && state.location.key === pendingState.location.key) {
      renderDfd.resolve();
    }
  }, [renderDfd, transition, state.location, pendingState]);
  // If we get interrupted with a new navigation during a transition, we skip
  // the active transition, let it cleanup, then kick it off again here
  external_React_namespaceObject.useEffect(() => {
    if (!vtContext.isTransitioning && interruption) {
      setPendingState(interruption.state);
      setVtContext({
        isTransitioning: true,
        flushSync: false,
        currentLocation: interruption.currentLocation,
        nextLocation: interruption.nextLocation
      });
      setInterruption(undefined);
    }
  }, [vtContext.isTransitioning, interruption]);
  external_React_namespaceObject.useEffect(() => {
     false ? 0 : void 0;
    // Only log this once on initial mount
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  let navigator = external_React_namespaceObject.useMemo(() => {
    return {
      createHref: router.createHref,
      encodeLocation: router.encodeLocation,
      go: n => router.navigate(n),
      push: (to, state, opts) => router.navigate(to, {
        state,
        preventScrollReset: opts == null ? void 0 : opts.preventScrollReset
      }),
      replace: (to, state, opts) => router.navigate(to, {
        replace: true,
        state,
        preventScrollReset: opts == null ? void 0 : opts.preventScrollReset
      })
    };
  }, [router]);
  let basename = router.basename || "/";
  let dataRouterContext = external_React_namespaceObject.useMemo(() => ({
    router,
    navigator,
    static: false,
    basename
  }), [router, navigator, basename]);
  let routerFuture = external_React_namespaceObject.useMemo(() => ({
    v7_relativeSplatPath: router.future.v7_relativeSplatPath
  }), [router.future.v7_relativeSplatPath]);
  external_React_namespaceObject.useEffect(() => logV6DeprecationWarnings(future, router.future), [future, router.future]);
  // The fragment and {null} here are important!  We need them to keep React 18's
  // useId happy when we are server-rendering since we may have a <script> here
  // containing the hydrated server-side staticContext (from StaticRouterProvider).
  // useId relies on the component tree structure to generate deterministic id's
  // so we need to ensure it remains the same on the client even though
  // we don't need the <script> tag
  return /*#__PURE__*/external_React_namespaceObject.createElement(external_React_namespaceObject.Fragment, null, /*#__PURE__*/external_React_namespaceObject.createElement(DataRouterContext.Provider, {
    value: dataRouterContext
  }, /*#__PURE__*/external_React_namespaceObject.createElement(DataRouterStateContext.Provider, {
    value: state
  }, /*#__PURE__*/external_React_namespaceObject.createElement(FetchersContext.Provider, {
    value: fetcherData.current
  }, /*#__PURE__*/external_React_namespaceObject.createElement(ViewTransitionContext.Provider, {
    value: vtContext
  }, /*#__PURE__*/external_React_namespaceObject.createElement(Router, {
    basename: basename,
    location: state.location,
    navigationType: state.historyAction,
    navigator: navigator,
    future: routerFuture
  }, state.initialized || router.future.v7_partialHydration ? (/*#__PURE__*/external_React_namespaceObject.createElement(MemoizedDataRoutes, {
    routes: router.routes,
    future: router.future,
    state: state
  })) : fallbackElement))))), null);
}
// Memoize to avoid re-renders when updating `ViewTransitionContext`
const MemoizedDataRoutes = /*#__PURE__*/external_React_namespaceObject.memo(dist_DataRoutes);
function dist_DataRoutes(_ref3) {
  let {
    routes,
    future,
    state
  } = _ref3;
  return useRoutesImpl(routes, undefined, state, future);
}
/**
 * A `<Router>` for use in web browsers. Provides the cleanest URLs.
 */
function BrowserRouter(_ref4) {
  let {
    basename,
    children,
    future,
    window
  } = _ref4;
  let historyRef = react_router_dom_dist_React.useRef();
  if (historyRef.current == null) {
    historyRef.current = dist_createBrowserHistory({
      window,
      v5Compat: true
    });
  }
  let history = historyRef.current;
  let [state, setStateImpl] = react_router_dom_dist_React.useState({
    action: history.action,
    location: history.location
  });
  let {
    v7_startTransition
  } = future || {};
  let setState = react_router_dom_dist_React.useCallback(newState => {
    v7_startTransition && dist_startTransitionImpl ? dist_startTransitionImpl(() => setStateImpl(newState)) : setStateImpl(newState);
  }, [setStateImpl, v7_startTransition]);
  react_router_dom_dist_React.useLayoutEffect(() => history.listen(setState), [history, setState]);
  react_router_dom_dist_React.useEffect(() => UNSAFE_logV6DeprecationWarnings(future), [future]);
  return /*#__PURE__*/react_router_dom_dist_React.createElement(dist_Router, {
    basename: basename,
    children: children,
    location: state.location,
    navigationType: state.action,
    navigator: history,
    future: future
  });
}
/**
 * A `<Router>` for use in web browsers. Stores the location in the hash
 * portion of the URL so it is not sent to the server.
 */
function HashRouter(_ref5) {
  let {
    basename,
    children,
    future,
    window
  } = _ref5;
  let historyRef = react_router_dom_dist_React.useRef();
  if (historyRef.current == null) {
    historyRef.current = dist_createHashHistory({
      window,
      v5Compat: true
    });
  }
  let history = historyRef.current;
  let [state, setStateImpl] = react_router_dom_dist_React.useState({
    action: history.action,
    location: history.location
  });
  let {
    v7_startTransition
  } = future || {};
  let setState = react_router_dom_dist_React.useCallback(newState => {
    v7_startTransition && dist_startTransitionImpl ? dist_startTransitionImpl(() => setStateImpl(newState)) : setStateImpl(newState);
  }, [setStateImpl, v7_startTransition]);
  react_router_dom_dist_React.useLayoutEffect(() => history.listen(setState), [history, setState]);
  react_router_dom_dist_React.useEffect(() => UNSAFE_logV6DeprecationWarnings(future), [future]);
  return /*#__PURE__*/react_router_dom_dist_React.createElement(dist_Router, {
    basename: basename,
    children: children,
    location: state.location,
    navigationType: state.action,
    navigator: history,
    future: future
  });
}
/**
 * A `<Router>` that accepts a pre-instantiated history object. It's important
 * to note that using your own history object is highly discouraged and may add
 * two versions of the history library to your bundles unless you use the same
 * version of the history library that React Router uses internally.
 */
function HistoryRouter(_ref6) {
  let {
    basename,
    children,
    future,
    history
  } = _ref6;
  let [state, setStateImpl] = react_router_dom_dist_React.useState({
    action: history.action,
    location: history.location
  });
  let {
    v7_startTransition
  } = future || {};
  let setState = react_router_dom_dist_React.useCallback(newState => {
    v7_startTransition && dist_startTransitionImpl ? dist_startTransitionImpl(() => setStateImpl(newState)) : setStateImpl(newState);
  }, [setStateImpl, v7_startTransition]);
  react_router_dom_dist_React.useLayoutEffect(() => history.listen(setState), [history, setState]);
  react_router_dom_dist_React.useEffect(() => UNSAFE_logV6DeprecationWarnings(future), [future]);
  return /*#__PURE__*/react_router_dom_dist_React.createElement(dist_Router, {
    basename: basename,
    children: children,
    location: state.location,
    navigationType: state.action,
    navigator: history,
    future: future
  });
}
if (false) // removed by dead control flow
{}
const isBrowser = typeof window !== "undefined" && typeof window.document !== "undefined" && typeof window.document.createElement !== "undefined";
const dist_ABSOLUTE_URL_REGEX = /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i;
/**
 * The public API for rendering a history-aware `<a>`.
 */
const Link = /*#__PURE__*/(/* unused pure expression or super */ null && (react_router_dom_dist_React.forwardRef(function LinkWithRef(_ref7, ref) {
  let {
      onClick,
      relative,
      reloadDocument,
      replace,
      state,
      target,
      to,
      preventScrollReset,
      viewTransition
    } = _ref7,
    rest = _objectWithoutPropertiesLoose(_ref7, _excluded);
  let {
    basename
  } = react_router_dom_dist_React.useContext(UNSAFE_NavigationContext);
  // Rendered into <a href> for absolute URLs
  let absoluteHref;
  let isExternal = false;
  if (typeof to === "string" && dist_ABSOLUTE_URL_REGEX.test(to)) {
    // Render the absolute href server- and client-side
    absoluteHref = to;
    // Only check for external origins client-side
    if (isBrowser) {
      try {
        let currentUrl = new URL(window.location.href);
        let targetUrl = to.startsWith("//") ? new URL(currentUrl.protocol + to) : new URL(to);
        let path = react_router_dom_dist_stripBasename(targetUrl.pathname, basename);
        if (targetUrl.origin === currentUrl.origin && path != null) {
          // Strip the protocol/origin/basename for same-origin absolute URLs
          to = path + targetUrl.search + targetUrl.hash;
        } else {
          isExternal = true;
        }
      } catch (e) {
        // We can't do external URL detection without a valid URL
         false ? 0 : void 0;
      }
    }
  }
  // Rendered into <a href> for relative URLs
  let href = dist_useHref(to, {
    relative
  });
  let internalOnClick = useLinkClickHandler(to, {
    replace,
    state,
    target,
    preventScrollReset,
    relative,
    viewTransition
  });
  function handleClick(event) {
    if (onClick) onClick(event);
    if (!event.defaultPrevented) {
      internalOnClick(event);
    }
  }
  return (
    /*#__PURE__*/
    // eslint-disable-next-line jsx-a11y/anchor-has-content
    react_router_dom_dist_React.createElement("a", react_router_dom_dist_extends({}, rest, {
      href: absoluteHref || href,
      onClick: isExternal || reloadDocument ? onClick : handleClick,
      ref: ref,
      target: target
    }))
  );
})));
if (false) // removed by dead control flow
{}
/**
 * A `<Link>` wrapper that knows if it's "active" or not.
 */
const NavLink = /*#__PURE__*/(/* unused pure expression or super */ null && (react_router_dom_dist_React.forwardRef(function NavLinkWithRef(_ref8, ref) {
  let {
      "aria-current": ariaCurrentProp = "page",
      caseSensitive = false,
      className: classNameProp = "",
      end = false,
      style: styleProp,
      to,
      viewTransition,
      children
    } = _ref8,
    rest = _objectWithoutPropertiesLoose(_ref8, _excluded2);
  let path = dist_useResolvedPath(to, {
    relative: rest.relative
  });
  let location = dist_useLocation();
  let routerState = react_router_dom_dist_React.useContext(UNSAFE_DataRouterStateContext);
  let {
    navigator,
    basename
  } = react_router_dom_dist_React.useContext(UNSAFE_NavigationContext);
  let isTransitioning = routerState != null &&
  // Conditional usage is OK here because the usage of a data router is static
  // eslint-disable-next-line react-hooks/rules-of-hooks
  useViewTransitionState(path) && viewTransition === true;
  let toPathname = navigator.encodeLocation ? navigator.encodeLocation(path).pathname : path.pathname;
  let locationPathname = location.pathname;
  let nextLocationPathname = routerState && routerState.navigation && routerState.navigation.location ? routerState.navigation.location.pathname : null;
  if (!caseSensitive) {
    locationPathname = locationPathname.toLowerCase();
    nextLocationPathname = nextLocationPathname ? nextLocationPathname.toLowerCase() : null;
    toPathname = toPathname.toLowerCase();
  }
  if (nextLocationPathname && basename) {
    nextLocationPathname = react_router_dom_dist_stripBasename(nextLocationPathname, basename) || nextLocationPathname;
  }
  // If the `to` has a trailing slash, look at that exact spot.  Otherwise,
  // we're looking for a slash _after_ what's in `to`.  For example:
  //
  // <NavLink to="/users"> and <NavLink to="/users/">
  // both want to look for a / at index 6 to match URL `/users/matt`
  const endSlashPosition = toPathname !== "/" && toPathname.endsWith("/") ? toPathname.length - 1 : toPathname.length;
  let isActive = locationPathname === toPathname || !end && locationPathname.startsWith(toPathname) && locationPathname.charAt(endSlashPosition) === "/";
  let isPending = nextLocationPathname != null && (nextLocationPathname === toPathname || !end && nextLocationPathname.startsWith(toPathname) && nextLocationPathname.charAt(toPathname.length) === "/");
  let renderProps = {
    isActive,
    isPending,
    isTransitioning
  };
  let ariaCurrent = isActive ? ariaCurrentProp : undefined;
  let className;
  if (typeof classNameProp === "function") {
    className = classNameProp(renderProps);
  } else {
    // If the className prop is not a function, we use a default `active`
    // class for <NavLink />s that are active. In v5 `active` was the default
    // value for `activeClassName`, but we are removing that API and can still
    // use the old default behavior for a cleaner upgrade path and keep the
    // simple styling rules working as they currently do.
    className = [classNameProp, isActive ? "active" : null, isPending ? "pending" : null, isTransitioning ? "transitioning" : null].filter(Boolean).join(" ");
  }
  let style = typeof styleProp === "function" ? styleProp(renderProps) : styleProp;
  return /*#__PURE__*/react_router_dom_dist_React.createElement(Link, react_router_dom_dist_extends({}, rest, {
    "aria-current": ariaCurrent,
    className: className,
    ref: ref,
    style: style,
    to: to,
    viewTransition: viewTransition
  }), typeof children === "function" ? children(renderProps) : children);
})));
if (false) // removed by dead control flow
{}
/**
 * A `@remix-run/router`-aware `<form>`. It behaves like a normal form except
 * that the interaction with the server is with `fetch` instead of new document
 * requests, allowing components to add nicer UX to the page as the form is
 * submitted and returns with data.
 */
const Form = /*#__PURE__*/(/* unused pure expression or super */ null && (react_router_dom_dist_React.forwardRef((_ref9, forwardedRef) => {
  let {
      fetcherKey,
      navigate,
      reloadDocument,
      replace,
      state,
      method = defaultMethod,
      action,
      onSubmit,
      relative,
      preventScrollReset,
      viewTransition
    } = _ref9,
    props = _objectWithoutPropertiesLoose(_ref9, _excluded3);
  let submit = useSubmit();
  let formAction = useFormAction(action, {
    relative
  });
  let formMethod = method.toLowerCase() === "get" ? "get" : "post";
  let submitHandler = event => {
    onSubmit && onSubmit(event);
    if (event.defaultPrevented) return;
    event.preventDefault();
    let submitter = event.nativeEvent.submitter;
    let submitMethod = (submitter == null ? void 0 : submitter.getAttribute("formmethod")) || method;
    submit(submitter || event.currentTarget, {
      fetcherKey,
      method: submitMethod,
      navigate,
      replace,
      state,
      relative,
      preventScrollReset,
      viewTransition
    });
  };
  return /*#__PURE__*/react_router_dom_dist_React.createElement("form", react_router_dom_dist_extends({
    ref: forwardedRef,
    method: formMethod,
    action: formAction,
    onSubmit: reloadDocument ? onSubmit : submitHandler
  }, props));
})));
if (false) // removed by dead control flow
{}
/**
 * This component will emulate the browser's scroll restoration on location
 * changes.
 */
function ScrollRestoration(_ref0) {
  let {
    getKey,
    storageKey
  } = _ref0;
  useScrollRestoration({
    getKey,
    storageKey
  });
  return null;
}
if (false) // removed by dead control flow
{}
//#endregion
////////////////////////////////////////////////////////////////////////////////
//#region Hooks
////////////////////////////////////////////////////////////////////////////////
var dist_DataRouterHook;
(function (DataRouterHook) {
  DataRouterHook["UseScrollRestoration"] = "useScrollRestoration";
  DataRouterHook["UseSubmit"] = "useSubmit";
  DataRouterHook["UseSubmitFetcher"] = "useSubmitFetcher";
  DataRouterHook["UseFetcher"] = "useFetcher";
  DataRouterHook["useViewTransitionState"] = "useViewTransitionState";
})(dist_DataRouterHook || (dist_DataRouterHook = {}));
var dist_DataRouterStateHook;
(function (DataRouterStateHook) {
  DataRouterStateHook["UseFetcher"] = "useFetcher";
  DataRouterStateHook["UseFetchers"] = "useFetchers";
  DataRouterStateHook["UseScrollRestoration"] = "useScrollRestoration";
})(dist_DataRouterStateHook || (dist_DataRouterStateHook = {}));
// Internal hooks
function dist_getDataRouterConsoleError(hookName) {
  return hookName + " must be used within a data router.  See https://reactrouter.com/v6/routers/picking-a-router.";
}
function dist_useDataRouterContext(hookName) {
  let ctx = react_router_dom_dist_React.useContext(UNSAFE_DataRouterContext);
  !ctx ?  false ? 0 : dist_UNSAFE_invariant(false) : void 0;
  return ctx;
}
function dist_useDataRouterState(hookName) {
  let state = react_router_dom_dist_React.useContext(UNSAFE_DataRouterStateContext);
  !state ?  false ? 0 : dist_UNSAFE_invariant(false) : void 0;
  return state;
}
// External hooks
/**
 * Handles the click behavior for router `<Link>` components. This is useful if
 * you need to create custom `<Link>` components with the same click behavior we
 * use in our exported `<Link>`.
 */
function useLinkClickHandler(to, _temp) {
  let {
    target,
    replace: replaceProp,
    state,
    preventScrollReset,
    relative,
    viewTransition
  } = _temp === void 0 ? {} : _temp;
  let navigate = dist_useNavigate();
  let location = dist_useLocation();
  let path = dist_useResolvedPath(to, {
    relative
  });
  return react_router_dom_dist_React.useCallback(event => {
    if (shouldProcessLinkClick(event, target)) {
      event.preventDefault();
      // If the URL hasn't changed, a regular <a> will do a replace instead of
      // a push, so do the same here unless the replace prop is explicitly set
      let replace = replaceProp !== undefined ? replaceProp : dist_createPath(location) === dist_createPath(path);
      navigate(to, {
        replace,
        state,
        preventScrollReset,
        relative,
        viewTransition
      });
    }
  }, [location, navigate, path, replaceProp, state, target, to, preventScrollReset, relative, viewTransition]);
}
/**
 * A convenient wrapper for reading and writing search parameters via the
 * URLSearchParams interface.
 */
function useSearchParams(defaultInit) {
   false ? 0 : void 0;
  let defaultSearchParamsRef = external_React_namespaceObject.useRef(createSearchParams(defaultInit));
  let hasSetSearchParamsRef = external_React_namespaceObject.useRef(false);
  let location = useLocation();
  let searchParams = external_React_namespaceObject.useMemo(() =>
  // Only merge in the defaults if we haven't yet called setSearchParams.
  // Once we call that we want those to take precedence, otherwise you can't
  // remove a param with setSearchParams({}) if it has an initial value
  getSearchParamsForLocation(location.search, hasSetSearchParamsRef.current ? null : defaultSearchParamsRef.current), [location.search]);
  let navigate = useNavigate();
  let setSearchParams = external_React_namespaceObject.useCallback((nextInit, navigateOptions) => {
    const newSearchParams = createSearchParams(typeof nextInit === "function" ? nextInit(searchParams) : nextInit);
    hasSetSearchParamsRef.current = true;
    navigate("?" + newSearchParams, navigateOptions);
  }, [navigate, searchParams]);
  return [searchParams, setSearchParams];
}
function validateClientSideSubmission() {
  if (typeof document === "undefined") {
    throw new Error("You are calling submit during the server render. " + "Try calling submit within a `useEffect` or callback instead.");
  }
}
let fetcherId = 0;
let getUniqueFetcherId = () => "__" + String(++fetcherId) + "__";
/**
 * Returns a function that may be used to programmatically submit a form (or
 * some arbitrary data) to the server.
 */
function useSubmit() {
  let {
    router
  } = dist_useDataRouterContext(dist_DataRouterHook.UseSubmit);
  let {
    basename
  } = react_router_dom_dist_React.useContext(UNSAFE_NavigationContext);
  let currentRouteId = UNSAFE_useRouteId();
  return react_router_dom_dist_React.useCallback(function (target, options) {
    if (options === void 0) {
      options = {};
    }
    validateClientSideSubmission();
    let {
      action,
      method,
      encType,
      formData,
      body
    } = getFormSubmissionInfo(target, basename);
    if (options.navigate === false) {
      let key = options.fetcherKey || getUniqueFetcherId();
      router.fetch(key, currentRouteId, options.action || action, {
        preventScrollReset: options.preventScrollReset,
        formData,
        body,
        formMethod: options.method || method,
        formEncType: options.encType || encType,
        flushSync: options.flushSync
      });
    } else {
      router.navigate(options.action || action, {
        preventScrollReset: options.preventScrollReset,
        formData,
        body,
        formMethod: options.method || method,
        formEncType: options.encType || encType,
        replace: options.replace,
        state: options.state,
        fromRouteId: currentRouteId,
        flushSync: options.flushSync,
        viewTransition: options.viewTransition
      });
    }
  }, [router, basename, currentRouteId]);
}
// v7: Eventually we should deprecate this entirely in favor of using the
// router method directly?
function useFormAction(action, _temp2) {
  let {
    relative
  } = _temp2 === void 0 ? {} : _temp2;
  let {
    basename
  } = react_router_dom_dist_React.useContext(UNSAFE_NavigationContext);
  let routeContext = react_router_dom_dist_React.useContext(UNSAFE_RouteContext);
  !routeContext ?  false ? 0 : dist_UNSAFE_invariant(false) : void 0;
  let [match] = routeContext.matches.slice(-1);
  // Shallow clone path so we can modify it below, otherwise we modify the
  // object referenced by useMemo inside useResolvedPath
  let path = react_router_dom_dist_extends({}, dist_useResolvedPath(action ? action : ".", {
    relative
  }));
  // If no action was specified, browsers will persist current search params
  // when determining the path, so match that behavior
  // https://github.com/remix-run/remix/issues/927
  let location = dist_useLocation();
  if (action == null) {
    // Safe to write to this directly here since if action was undefined, we
    // would have called useResolvedPath(".") which will never include a search
    path.search = location.search;
    // When grabbing search params from the URL, remove any included ?index param
    // since it might not apply to our contextual route.  We add it back based
    // on match.route.index below
    let params = new URLSearchParams(path.search);
    let indexValues = params.getAll("index");
    let hasNakedIndexParam = indexValues.some(v => v === "");
    if (hasNakedIndexParam) {
      params.delete("index");
      indexValues.filter(v => v).forEach(v => params.append("index", v));
      let qs = params.toString();
      path.search = qs ? "?" + qs : "";
    }
  }
  if ((!action || action === ".") && match.route.index) {
    path.search = path.search ? path.search.replace(/^\?/, "?index&") : "?index";
  }
  // If we're operating within a basename, prepend it to the pathname prior
  // to creating the form action.  If this is a root navigation, then just use
  // the raw basename which allows the basename to have full control over the
  // presence of a trailing slash on root actions
  if (basename !== "/") {
    path.pathname = path.pathname === "/" ? basename : react_router_dom_dist_joinPaths([basename, path.pathname]);
  }
  return dist_createPath(path);
}
// TODO: (v7) Change the useFetcher generic default from `any` to `unknown`
/**
 * Interacts with route loaders and actions without causing a navigation. Great
 * for any interaction that stays on the same page.
 */
function useFetcher(_temp3) {
  var _route$matches;
  let {
    key
  } = _temp3 === void 0 ? {} : _temp3;
  let {
    router
  } = dist_useDataRouterContext(dist_DataRouterHook.UseFetcher);
  let state = dist_useDataRouterState(dist_DataRouterStateHook.UseFetcher);
  let fetcherData = react_router_dom_dist_React.useContext(FetchersContext);
  let route = react_router_dom_dist_React.useContext(UNSAFE_RouteContext);
  let routeId = (_route$matches = route.matches[route.matches.length - 1]) == null ? void 0 : _route$matches.route.id;
  !fetcherData ?  false ? 0 : dist_UNSAFE_invariant(false) : void 0;
  !route ?  false ? 0 : dist_UNSAFE_invariant(false) : void 0;
  !(routeId != null) ?  false ? 0 : dist_UNSAFE_invariant(false) : void 0;
  // Fetcher key handling
  // OK to call conditionally to feature detect `useId`
  // eslint-disable-next-line react-hooks/rules-of-hooks
  let defaultKey = useIdImpl ? useIdImpl() : "";
  let [fetcherKey, setFetcherKey] = react_router_dom_dist_React.useState(key || defaultKey);
  if (key && key !== fetcherKey) {
    setFetcherKey(key);
  } else if (!fetcherKey) {
    // We will only fall through here when `useId` is not available
    setFetcherKey(getUniqueFetcherId());
  }
  // Registration/cleanup
  react_router_dom_dist_React.useEffect(() => {
    router.getFetcher(fetcherKey);
    return () => {
      // Tell the router we've unmounted - if v7_fetcherPersist is enabled this
      // will not delete immediately but instead queue up a delete after the
      // fetcher returns to an `idle` state
      router.deleteFetcher(fetcherKey);
    };
  }, [router, fetcherKey]);
  // Fetcher additions
  let load = react_router_dom_dist_React.useCallback((href, opts) => {
    !routeId ?  false ? 0 : dist_UNSAFE_invariant(false) : void 0;
    router.fetch(fetcherKey, routeId, href, opts);
  }, [fetcherKey, routeId, router]);
  let submitImpl = useSubmit();
  let submit = react_router_dom_dist_React.useCallback((target, opts) => {
    submitImpl(target, react_router_dom_dist_extends({}, opts, {
      navigate: false,
      fetcherKey
    }));
  }, [fetcherKey, submitImpl]);
  let FetcherForm = react_router_dom_dist_React.useMemo(() => {
    let FetcherForm = /*#__PURE__*/react_router_dom_dist_React.forwardRef((props, ref) => {
      return /*#__PURE__*/react_router_dom_dist_React.createElement(Form, react_router_dom_dist_extends({}, props, {
        navigate: false,
        fetcherKey: fetcherKey,
        ref: ref
      }));
    });
    if (false) // removed by dead control flow
{}
    return FetcherForm;
  }, [fetcherKey]);
  // Exposed FetcherWithComponents
  let fetcher = state.fetchers.get(fetcherKey) || dist_IDLE_FETCHER;
  let data = fetcherData.get(fetcherKey);
  let fetcherWithComponents = react_router_dom_dist_React.useMemo(() => react_router_dom_dist_extends({
    Form: FetcherForm,
    submit,
    load
  }, fetcher, {
    data
  }), [FetcherForm, submit, load, fetcher, data]);
  return fetcherWithComponents;
}
/**
 * Provides all fetchers currently on the page. Useful for layouts and parent
 * routes that need to provide pending/optimistic UI regarding the fetch.
 */
function useFetchers() {
  let state = dist_useDataRouterState(dist_DataRouterStateHook.UseFetchers);
  return Array.from(state.fetchers.entries()).map(_ref1 => {
    let [key, fetcher] = _ref1;
    return react_router_dom_dist_extends({}, fetcher, {
      key
    });
  });
}
const SCROLL_RESTORATION_STORAGE_KEY = "react-router-scroll-positions";
let savedScrollPositions = (/* unused pure expression or super */ null && ({}));
/**
 * When rendered inside a RouterProvider, will restore scroll positions on navigations
 */
function useScrollRestoration(_temp4) {
  let {
    getKey,
    storageKey
  } = _temp4 === void 0 ? {} : _temp4;
  let {
    router
  } = dist_useDataRouterContext(dist_DataRouterHook.UseScrollRestoration);
  let {
    restoreScrollPosition,
    preventScrollReset
  } = dist_useDataRouterState(dist_DataRouterStateHook.UseScrollRestoration);
  let {
    basename
  } = react_router_dom_dist_React.useContext(UNSAFE_NavigationContext);
  let location = dist_useLocation();
  let matches = dist_useMatches();
  let navigation = dist_useNavigation();
  // Trigger manual scroll restoration while we're active
  react_router_dom_dist_React.useEffect(() => {
    window.history.scrollRestoration = "manual";
    return () => {
      window.history.scrollRestoration = "auto";
    };
  }, []);
  // Save positions on pagehide
  usePageHide(react_router_dom_dist_React.useCallback(() => {
    if (navigation.state === "idle") {
      let key = (getKey ? getKey(location, matches) : null) || location.key;
      savedScrollPositions[key] = window.scrollY;
    }
    try {
      sessionStorage.setItem(storageKey || SCROLL_RESTORATION_STORAGE_KEY, JSON.stringify(savedScrollPositions));
    } catch (error) {
       false ? 0 : void 0;
    }
    window.history.scrollRestoration = "auto";
  }, [storageKey, getKey, navigation.state, location, matches]));
  // Read in any saved scroll locations
  if (typeof document !== "undefined") {
    // eslint-disable-next-line react-hooks/rules-of-hooks
    react_router_dom_dist_React.useLayoutEffect(() => {
      try {
        let sessionPositions = sessionStorage.getItem(storageKey || SCROLL_RESTORATION_STORAGE_KEY);
        if (sessionPositions) {
          savedScrollPositions = JSON.parse(sessionPositions);
        }
      } catch (e) {
        // no-op, use default empty object
      }
    }, [storageKey]);
    // Enable scroll restoration in the router
    // eslint-disable-next-line react-hooks/rules-of-hooks
    react_router_dom_dist_React.useLayoutEffect(() => {
      let getKeyWithoutBasename = getKey && basename !== "/" ? (location, matches) => getKey(// Strip the basename to match useLocation()
      react_router_dom_dist_extends({}, location, {
        pathname: react_router_dom_dist_stripBasename(location.pathname, basename) || location.pathname
      }), matches) : getKey;
      let disableScrollRestoration = router == null ? void 0 : router.enableScrollRestoration(savedScrollPositions, () => window.scrollY, getKeyWithoutBasename);
      return () => disableScrollRestoration && disableScrollRestoration();
    }, [router, basename, getKey]);
    // Restore scrolling when state.restoreScrollPosition changes
    // eslint-disable-next-line react-hooks/rules-of-hooks
    react_router_dom_dist_React.useLayoutEffect(() => {
      // Explicit false means don't do anything (used for submissions)
      if (restoreScrollPosition === false) {
        return;
      }
      // been here before, scroll to it
      if (typeof restoreScrollPosition === "number") {
        window.scrollTo(0, restoreScrollPosition);
        return;
      }
      // try to scroll to the hash
      if (location.hash) {
        let el = document.getElementById(decodeURIComponent(location.hash.slice(1)));
        if (el) {
          el.scrollIntoView();
          return;
        }
      }
      // Don't reset if this navigation opted out
      if (preventScrollReset === true) {
        return;
      }
      // otherwise go to the top on new locations
      window.scrollTo(0, 0);
    }, [location, restoreScrollPosition, preventScrollReset]);
  }
}
/**
 * Setup a callback to be fired on the window's `beforeunload` event. This is
 * useful for saving some data to `window.localStorage` just before the page
 * refreshes.
 *
 * Note: The `callback` argument should be a function created with
 * `React.useCallback()`.
 */
function useBeforeUnload(callback, options) {
  let {
    capture
  } = options || {};
  react_router_dom_dist_React.useEffect(() => {
    let opts = capture != null ? {
      capture
    } : undefined;
    window.addEventListener("beforeunload", callback, opts);
    return () => {
      window.removeEventListener("beforeunload", callback, opts);
    };
  }, [callback, capture]);
}
/**
 * Setup a callback to be fired on the window's `pagehide` event. This is
 * useful for saving some data to `window.localStorage` just before the page
 * refreshes.  This event is better supported than beforeunload across browsers.
 *
 * Note: The `callback` argument should be a function created with
 * `React.useCallback()`.
 */
function usePageHide(callback, options) {
  let {
    capture
  } = options || {};
  react_router_dom_dist_React.useEffect(() => {
    let opts = capture != null ? {
      capture
    } : undefined;
    window.addEventListener("pagehide", callback, opts);
    return () => {
      window.removeEventListener("pagehide", callback, opts);
    };
  }, [callback, capture]);
}
/**
 * Wrapper around useBlocker to show a window.confirm prompt to users instead
 * of building a custom UI with useBlocker.
 *
 * Warning: This has *a lot of rough edges* and behaves very differently (and
 * very incorrectly in some cases) across browsers if user click addition
 * back/forward navigations while the confirm is open.  Use at your own risk.
 */
function usePrompt(_ref10) {
  let {
    when,
    message
  } = _ref10;
  let blocker = dist_useBlocker(when);
  react_router_dom_dist_React.useEffect(() => {
    if (blocker.state === "blocked") {
      let proceed = window.confirm(message);
      if (proceed) {
        // This timeout is needed to avoid a weird "race" on POP navigations
        // between the `window.history` revert navigation and the result of
        // `window.confirm`
        setTimeout(blocker.proceed, 0);
      } else {
        blocker.reset();
      }
    }
  }, [blocker, message]);
  react_router_dom_dist_React.useEffect(() => {
    if (blocker.state === "blocked" && !when) {
      blocker.reset();
    }
  }, [blocker, when]);
}
/**
 * Return a boolean indicating if there is an active view transition to the
 * given href.  You can use this value to render CSS classes or viewTransitionName
 * styles onto your elements
 *
 * @param href The destination href
 * @param [opts.relative] Relative routing type ("route" | "path")
 */
function useViewTransitionState(to, opts) {
  if (opts === void 0) {
    opts = {};
  }
  let vtContext = react_router_dom_dist_React.useContext(ViewTransitionContext);
  !(vtContext != null) ?  false ? 0 : dist_UNSAFE_invariant(false) : void 0;
  let {
    basename
  } = dist_useDataRouterContext(dist_DataRouterHook.useViewTransitionState);
  let path = dist_useResolvedPath(to, {
    relative: opts.relative
  });
  if (!vtContext.isTransitioning) {
    return false;
  }
  let currentPath = react_router_dom_dist_stripBasename(vtContext.currentLocation.pathname, basename) || vtContext.currentLocation.pathname;
  let nextPath = react_router_dom_dist_stripBasename(vtContext.nextLocation.pathname, basename) || vtContext.nextLocation.pathname;
  // Transition is active if we're going to or coming from the indicated
  // destination.  This ensures that other PUSH navigations that reverse
  // an indicated transition apply.  I.e., on the list view you have:
  //
  //   <NavLink to="/details/1" viewTransition>
  //
  // If you click the breadcrumb back to the list view:
  //
  //   <NavLink to="/list" viewTransition>
  //
  // We should apply the transition because it's indicated as active going
  // from /list -> /details/1 and therefore should be active on the reverse
  // (even though this isn't strictly a POP reverse)
  return react_router_dom_dist_matchPath(path.pathname, nextPath) != null || react_router_dom_dist_matchPath(path.pathname, currentPath) != null;
}
//#endregion


//# sourceMappingURL=index.js.map

;// ./assets/src/admin/components/MainPageHeader.js
function _objectDestructuringEmpty(t) { if (null == t) throw new TypeError("Cannot destructure " + t); }
function MainPageHeader_extends() { return MainPageHeader_extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, MainPageHeader_extends.apply(null, arguments); }
var MainPageHeader_React = window.React;
var _window$antd = window.antd,
  Button = _window$antd.Button,
  PageHeader = _window$antd.PageHeader,
  Dropdown = _window$antd.Dropdown;
var __ = wp.i18n.__;
function MainPageHeader(_ref) {
  var props = MainPageHeader_extends({}, (_objectDestructuringEmpty(_ref), _ref));
  /**
   * Main page header more info button items link
   *  */
  var infoMenuItems = [{
    key: "1",
    label: /*#__PURE__*/MainPageHeader_React.createElement("a", {
      target: "_blank",
      rel: "noopener noreferrer",
      href: "https://apselo.com/support/"
    }, __("Need Help?", 'authorsy'))
  }, {
    key: "2",
    label: /*#__PURE__*/MainPageHeader_React.createElement("a", {
      target: "_blank",
      rel: "noopener noreferrer",
      href: "https://apselo.com/docs/"
    }, __("Documentation", 'authorsy'))
  }];
  var DropdownMenu = function DropdownMenu() {
    return (
      /*#__PURE__*/
      /**
       * Main page dropdown button
       */
      MainPageHeader_React.createElement(Dropdown, {
        key: "more-info",
        overlayClassName: "action-area",
        menu: {
          items: infoMenuItems
        },
        placement: "bottomRight"
      }, /*#__PURE__*/MainPageHeader_React.createElement(Button, {
        type: "text"
      }, " ", __("Help", 'authorsy'), " "))
    );
  };
  return /*#__PURE__*/MainPageHeader_React.createElement("div", {
    className: "page-header-wrapper"
  }, /*#__PURE__*/MainPageHeader_React.createElement(PageHeader, MainPageHeader_extends({
    ghost: false
  }, props, {
    extra: [/*#__PURE__*/MainPageHeader_React.createElement(DropdownMenu, {
      key: "more-info"
    })]
  })));
}
;// ./assets/src/admin/components/TextInput.js
var TextInput_excluded = ["className", "name", "label", "required", "rules", "labelCol", "wrapperCol", "tooltip"];
function TextInput_extends() { return TextInput_extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, TextInput_extends.apply(null, arguments); }
function _objectWithoutProperties(e, t) { if (null == e) return {}; var o, r, i = TextInput_objectWithoutPropertiesLoose(e, t); if (Object.getOwnPropertySymbols) { var n = Object.getOwnPropertySymbols(e); for (r = 0; r < n.length; r++) o = n[r], -1 === t.indexOf(o) && {}.propertyIsEnumerable.call(e, o) && (i[o] = e[o]); } return i; }
function TextInput_objectWithoutPropertiesLoose(r, e) { if (null == r) return {}; var t = {}; for (var n in r) if ({}.hasOwnProperty.call(r, n)) { if (-1 !== e.indexOf(n)) continue; t[n] = r[n]; } return t; }
var TextInput_window$antd = window.antd,
  Input = TextInput_window$antd.Input,
  TextInput_Form = TextInput_window$antd.Form;
function TextInput(_ref) {
  var _ref$className = _ref.className,
    className = _ref$className === void 0 ? "" : _ref$className,
    name = _ref.name,
    _ref$label = _ref.label,
    label = _ref$label === void 0 ? "" : _ref$label,
    _ref$required = _ref.required,
    required = _ref$required === void 0 ? false : _ref$required,
    _ref$rules = _ref.rules,
    rules = _ref$rules === void 0 ? [] : _ref$rules,
    _ref$labelCol = _ref.labelCol,
    labelCol = _ref$labelCol === void 0 ? {} : _ref$labelCol,
    _ref$wrapperCol = _ref.wrapperCol,
    wrapperCol = _ref$wrapperCol === void 0 ? {} : _ref$wrapperCol,
    _ref$tooltip = _ref.tooltip,
    tooltip = _ref$tooltip === void 0 ? "" : _ref$tooltip,
    props = _objectWithoutProperties(_ref, TextInput_excluded);
  return /*#__PURE__*/React.createElement(TextInput_Form.Item, {
    className: "ea-input ".concat(className),
    label: label,
    labelCol: labelCol,
    wrapperCol: wrapperCol,
    name: name,
    tooltip: tooltip,
    rules: rules
  }, /*#__PURE__*/React.createElement(Input, TextInput_extends({}, props, {
    size: "large"
  })));
}
/* harmony default export */ const components_TextInput = (TextInput);
;// ./assets/src/admin/actionCreators/actions.js
var actions = {
  SET_STATE: "SET_STATE",
  SET_SETTINGS: "SET_SETTINGS",
  SET_SETTINGS_COLOR: "SET_SETTINGS_COLOR",
  SET_SETTINGS_LOADING: "SET_SETTINGS_LOADING",
  SET_AUTHORS: "SET_AUTHORS",
  SET_AUTHOR: "SET_AUTHOR"
};
;// ./assets/src/admin/reducers/settingsReducer.js
function _typeof(o) { "@babel/helpers - typeof"; return _typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, _typeof(o); }
function ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function _objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? ownKeys(Object(t), !0).forEach(function (r) { _defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function _defineProperty(e, r, t) { return (r = _toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function _toPropertyKey(t) { var i = _toPrimitive(t, "string"); return "symbol" == _typeof(i) ? i : i + ""; }
function _toPrimitive(t, r) { if ("object" != _typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != _typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }

var settingsReducer = function settingsReducer(state, action) {
  var field = action.field,
    payload = action.payload;
  switch (action.type) {
    case actions.SET_SETTINGS_LOADING:
      {
        return _objectSpread(_objectSpread({}, state), {}, {
          loading: payload
        });
      }
    case actions.SET_SETTINGS:
      {
        return _objectSpread(_objectSpread({}, state), {}, {
          settings: _objectSpread(_objectSpread({}, state === null || state === void 0 ? void 0 : state.settings), payload)
        });
      }
    default:
      return state;
  }
};
;// ./assets/src/admin/reducers/authorReducer.js
function authorReducer_typeof(o) { "@babel/helpers - typeof"; return authorReducer_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, authorReducer_typeof(o); }
function authorReducer_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function authorReducer_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? authorReducer_ownKeys(Object(t), !0).forEach(function (r) { authorReducer_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : authorReducer_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function authorReducer_defineProperty(e, r, t) { return (r = authorReducer_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function authorReducer_toPropertyKey(t) { var i = authorReducer_toPrimitive(t, "string"); return "symbol" == authorReducer_typeof(i) ? i : i + ""; }
function authorReducer_toPrimitive(t, r) { if ("object" != authorReducer_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != authorReducer_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }

var authorReducer = function authorReducer(state, action) {
  var field = action.field,
    payload = action.payload;
  switch (action.type) {
    case actions.SET_AUTHORS:
      {
        return authorReducer_objectSpread(authorReducer_objectSpread({}, state), {}, {
          authors: payload
        });
      }
    case actions.SET_AUTHOR:
      {
        return authorReducer_objectSpread(authorReducer_objectSpread({}, state), {}, {
          author: payload
        });
      }
    default:
      return state;
  }
};
;// ./assets/src/admin/reducers/index.js


var mainReducer = function mainReducer(_ref, action) {
  var _wp;
  var settings = _ref.settings,
    author = _ref.author;
  var _reducers = {
    settings: settingsReducer(settings, action),
    author: authorReducer(author, action)
  };
  var reducers = (_wp = wp) === null || _wp === void 0 || (_wp = _wp.hooks) === null || _wp === void 0 ? void 0 : _wp.applyFilters("authorsy_reducer", _reducers, {}, action);
  return reducers;
};
/* harmony default export */ const reducers = (mainReducer);
;// ./assets/src/admin/context/createContext.js
var createContext_React = window.React;
var createContext = createContext_React.createContext;
var AuthorsyContext = createContext();
;// ./assets/src/admin/context/state.js
var initialState = {
  settings: {},
  loading: false,
  author: {
    author: {}
  }
};

;// ./assets/src/admin/context/provider.js
var _wp;
var provider_React = window.React;
var useContext = provider_React.useContext,
  useReducer = provider_React.useReducer;



var _wp$hooks = (_wp = wp) === null || _wp === void 0 ? void 0 : _wp.hooks,
  applyFilters = _wp$hooks.applyFilters;

var AuthorsyProvider = function AuthorsyProvider(_ref) {
  var children = _ref.children;
  return /*#__PURE__*/provider_React.createElement(AuthorsyContext.Provider, {
    value: useReducer(reducers, initialState)
  }, children);
};
var useStateValue = function useStateValue() {
  return useContext(AuthorsyContext);
};
AuthorsyProvider = applyFilters("Authorsy_ctx", AuthorsyProvider, useStateValue, actions);
/* harmony default export */ const provider = (AuthorsyProvider);
;// ./node_modules/axios/lib/helpers/bind.js


/**
 * Create a bound version of a function with a specified `this` context
 *
 * @param {Function} fn - The function to bind
 * @param {*} thisArg - The value to be passed as the `this` parameter
 * @returns {Function} A new function that will call the original function with the specified `this` context
 */
function bind(fn, thisArg) {
  return function wrap() {
    return fn.apply(thisArg, arguments);
  };
}

;// ./node_modules/axios/lib/utils.js




// utils is a library of generic helper functions non-specific to axios

const { toString: utils_toString } = Object.prototype;
const { getPrototypeOf } = Object;
const { iterator, toStringTag } = Symbol;

/* Creating a function that will check if an object has a property. */
const utils_hasOwnProperty = (
  ({ hasOwnProperty }) =>
  (obj, prop) =>
    hasOwnProperty.call(obj, prop)
)(Object.prototype);

/**
 * Walk the prototype chain (excluding the shared Object.prototype) looking for
 * an own `prop`. This distinguishes genuine own/inherited members — including
 * class accessors and template prototypes — from members injected via
 * Object.prototype pollution (e.g. `Object.prototype.username = '...'`), which
 * live on Object.prototype itself and are therefore never matched.
 *
 * @param {*} thing The value whose chain to inspect
 * @param {string|symbol} prop The property key to look for
 *
 * @returns {boolean} True when `prop` is owned below Object.prototype
 */
const hasOwnInPrototypeChain = (thing, prop) => {
  let obj = thing;
  const seen = [];

  while (obj != null && obj !== Object.prototype) {
    if (seen.indexOf(obj) !== -1) {
      return false;
    }
    seen.push(obj);

    if (utils_hasOwnProperty(obj, prop)) {
      return true;
    }
    obj = getPrototypeOf(obj);
  }
  return false;
};

/**
 * Read `obj[prop]` only when it is safe from Object.prototype pollution. Own
 * properties and members inherited from a non-Object.prototype source (a class
 * instance or template object) are honored; a value reachable only through a
 * polluted Object.prototype is ignored and `undefined` is returned.
 *
 * @param {*} obj The source object
 * @param {string|symbol} prop The property key to read
 *
 * @returns {*} The resolved value, or undefined when unsafe/absent
 */
const getSafeProp = (obj, prop) =>
  obj != null && hasOwnInPrototypeChain(obj, prop) ? obj[prop] : undefined;

const kindOf = ((cache) => (thing) => {
  const str = utils_toString.call(thing);
  return cache[str] || (cache[str] = str.slice(8, -1).toLowerCase());
})(Object.create(null));

const kindOfTest = (type) => {
  type = type.toLowerCase();
  return (thing) => kindOf(thing) === type;
};

const typeOfTest = (type) => (thing) => typeof thing === type;

/**
 * Determine if a value is a non-null object
 *
 * @param {Object} val The value to test
 *
 * @returns {boolean} True if value is an Array, otherwise false
 */
const { isArray } = Array;

/**
 * Determine if a value is undefined
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if the value is undefined, otherwise false
 */
const isUndefined = typeOfTest('undefined');

/**
 * Determine if a value is a Buffer
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if value is a Buffer, otherwise false
 */
function isBuffer(val) {
  return (
    val !== null &&
    !isUndefined(val) &&
    val.constructor !== null &&
    !isUndefined(val.constructor) &&
    isFunction(val.constructor.isBuffer) &&
    val.constructor.isBuffer(val)
  );
}

/**
 * Determine if a value is an ArrayBuffer
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if value is an ArrayBuffer, otherwise false
 */
const isArrayBuffer = kindOfTest('ArrayBuffer');

/**
 * Determine if a value is a view on an ArrayBuffer
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if value is a view on an ArrayBuffer, otherwise false
 */
function isArrayBufferView(val) {
  let result;
  if (typeof ArrayBuffer !== 'undefined' && ArrayBuffer.isView) {
    result = ArrayBuffer.isView(val);
  } else {
    result = val && val.buffer && isArrayBuffer(val.buffer);
  }
  return result;
}

/**
 * Determine if a value is a String
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if value is a String, otherwise false
 */
const isString = typeOfTest('string');

/**
 * Determine if a value is a Function
 *
 * @param {*} val The value to test
 * @returns {boolean} True if value is a Function, otherwise false
 */
const isFunction = typeOfTest('function');

/**
 * Determine if a value is a Number
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if value is a Number, otherwise false
 */
const isNumber = typeOfTest('number');

/**
 * Determine if a value is an Object
 *
 * @param {*} thing The value to test
 *
 * @returns {boolean} True if value is an Object, otherwise false
 */
const isObject = (thing) => thing !== null && typeof thing === 'object';

/**
 * Determine if a value is a Boolean
 *
 * @param {*} thing The value to test
 * @returns {boolean} True if value is a Boolean, otherwise false
 */
const isBoolean = (thing) => thing === true || thing === false;

/**
 * Determine if a value is a plain Object
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if value is a plain Object, otherwise false
 */
const isPlainObject = (val) => {
  if (!isObject(val)) {
    return false;
  }

  const prototype = getPrototypeOf(val);
  return (
    (prototype === null ||
      prototype === Object.prototype ||
      getPrototypeOf(prototype) === null) &&
    // Treat any genuine (non-Object.prototype-polluted) Symbol.toStringTag or
    // Symbol.iterator as evidence the value is a tagged/iterable type rather
    // than a plain object, while ignoring keys injected onto Object.prototype.
    !hasOwnInPrototypeChain(val, toStringTag) &&
    !hasOwnInPrototypeChain(val, iterator)
  );
};

/**
 * Determine if a value is an empty object (safely handles Buffers)
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if value is an empty object, otherwise false
 */
const isEmptyObject = (val) => {
  // Early return for non-objects or Buffers to prevent RangeError
  if (!isObject(val) || isBuffer(val)) {
    return false;
  }

  try {
    return Object.keys(val).length === 0 && Object.getPrototypeOf(val) === Object.prototype;
  } catch (e) {
    // Fallback for any other objects that might cause RangeError with Object.keys()
    return false;
  }
};

/**
 * Determine if a value is a Date
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if value is a Date, otherwise false
 */
const isDate = kindOfTest('Date');

/**
 * Determine if a value is a File
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if value is a File, otherwise false
 */
const isFile = kindOfTest('File');

/**
 * Determine if a value is a React Native Blob
 * React Native "blob": an object with a `uri` attribute. Optionally, it can
 * also have a `name` and `type` attribute to specify filename and content type
 *
 * @see https://github.com/facebook/react-native/blob/26684cf3adf4094eb6c405d345a75bf8c7c0bf88/Libraries/Network/FormData.js#L68-L71
 *
 * @param {*} value The value to test
 *
 * @returns {boolean} True if value is a React Native Blob, otherwise false
 */
const isReactNativeBlob = (value) => {
  return !!(value && typeof value.uri !== 'undefined');
};

/**
 * Determine if environment is React Native
 * ReactNative `FormData` has a non-standard `getParts()` method
 *
 * @param {*} formData The formData to test
 *
 * @returns {boolean} True if environment is React Native, otherwise false
 */
const isReactNative = (formData) => formData && typeof formData.getParts !== 'undefined';

/**
 * Determine if a value is a Blob
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if value is a Blob, otherwise false
 */
const isBlob = kindOfTest('Blob');

/**
 * Determine if a value is a FileList
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if value is a FileList, otherwise false
 */
const isFileList = kindOfTest('FileList');

/**
 * Determine if a value is a Stream
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if value is a Stream, otherwise false
 */
const isStream = (val) => isObject(val) && isFunction(val.pipe);

/**
 * Determine if a value is a FormData
 *
 * @param {*} thing The value to test
 *
 * @returns {boolean} True if value is an FormData, otherwise false
 */
function getGlobal() {
  if (typeof globalThis !== 'undefined') return globalThis;
  if (typeof self !== 'undefined') return self;
  if (typeof window !== 'undefined') return window;
  if (typeof __webpack_require__.g !== 'undefined') return __webpack_require__.g;
  return {};
}

const G = getGlobal();
const FormDataCtor = typeof G.FormData !== 'undefined' ? G.FormData : undefined;

const isFormData = (thing) => {
  if (!thing) return false;
  if (FormDataCtor && thing instanceof FormDataCtor) return true;
  // Reject plain objects inheriting directly from Object.prototype so prototype-pollution gadgets can't spoof FormData.
  const proto = getPrototypeOf(thing);
  if (!proto || proto === Object.prototype) return false;
  if (!isFunction(thing.append)) return false;
  const kind = kindOf(thing);
  return (
    kind === 'formdata' ||
    // detect form-data instance
    (kind === 'object' && isFunction(thing.toString) && thing.toString() === '[object FormData]')
  );
};

/**
 * Determine if a value is a URLSearchParams object
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if value is a URLSearchParams object, otherwise false
 */
const isURLSearchParams = kindOfTest('URLSearchParams');

const [isReadableStream, isRequest, utils_isResponse, isHeaders] = [
  'ReadableStream',
  'Request',
  'Response',
  'Headers',
].map(kindOfTest);

/**
 * Trim excess whitespace off the beginning and end of a string
 *
 * @param {String} str The String to trim
 *
 * @returns {String} The String freed of excess whitespace
 */
const trim = (str) => {
  return str.trim ? str.trim() : str.replace(/^[\s\uFEFF\xA0]+|[\s\uFEFF\xA0]+$/g, '');
};
/**
 * Iterate over an Array or an Object invoking a function for each item.
 *
 * If `obj` is an Array callback will be called passing
 * the value, index, and complete array for each item.
 *
 * If 'obj' is an Object callback will be called passing
 * the value, key, and complete object for each property.
 *
 * @param {Object|Array<unknown>} obj The object to iterate
 * @param {Function} fn The callback to invoke for each item
 *
 * @param {Object} [options]
 * @param {Boolean} [options.allOwnKeys = false]
 * @returns {any}
 */
function forEach(obj, fn, { allOwnKeys = false } = {}) {
  // Don't bother if no value provided
  if (obj === null || typeof obj === 'undefined') {
    return;
  }

  let i;
  let l;

  // Force an array if not already something iterable
  if (typeof obj !== 'object') {
    /*eslint no-param-reassign:0*/
    obj = [obj];
  }

  if (isArray(obj)) {
    // Iterate over array values
    for (i = 0, l = obj.length; i < l; i++) {
      fn.call(null, obj[i], i, obj);
    }
  } else {
    // Buffer check
    if (isBuffer(obj)) {
      return;
    }

    // Iterate over object keys
    const keys = allOwnKeys ? Object.getOwnPropertyNames(obj) : Object.keys(obj);
    const len = keys.length;
    let key;

    for (i = 0; i < len; i++) {
      key = keys[i];
      fn.call(null, obj[key], key, obj);
    }
  }
}

/**
 * Finds a key in an object, case-insensitive, returning the actual key name.
 * Returns null if the object is a Buffer or if no match is found.
 *
 * @param {Object} obj - The object to search.
 * @param {string} key - The key to find (case-insensitive).
 * @returns {?string} The actual key name if found, otherwise null.
 */
function findKey(obj, key) {
  if (isBuffer(obj)) {
    return null;
  }

  key = key.toLowerCase();
  const keys = Object.keys(obj);
  let i = keys.length;
  let _key;
  while (i-- > 0) {
    _key = keys[i];
    if (key === _key.toLowerCase()) {
      return _key;
    }
  }
  return null;
}

const _global = (() => {
  /*eslint no-undef:0*/
  if (typeof globalThis !== 'undefined') return globalThis;
  return typeof self !== 'undefined' ? self : typeof window !== 'undefined' ? window : __webpack_require__.g;
})();

const isContextDefined = (context) => !isUndefined(context) && context !== _global;

/**
 * Accepts varargs expecting each argument to be an object, then
 * immutably merges the properties of each object and returns result.
 *
 * When multiple objects contain the same key the later object in
 * the arguments list will take precedence.
 *
 * Example:
 *
 * ```js
 * const result = merge({foo: 123}, {foo: 456});
 * console.log(result.foo); // outputs 456
 * ```
 *
 * @param {Object} obj1 Object to merge
 *
 * @returns {Object} Result of all merge properties
 */
function merge(...objs) {
  const { caseless, skipUndefined } = (isContextDefined(this) && this) || {};
  const result = {};
  const assignValue = (val, key) => {
    // Skip dangerous property names to prevent prototype pollution
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      return;
    }

    // findKey lowercases the key, so caseless lookup only applies to strings —
    // symbol keys are identity-matched.
    const targetKey = (caseless && typeof key === 'string' && findKey(result, key)) || key;
    // Read via own-prop only — a bare `result[targetKey]` walks the prototype
    // chain, so a polluted Object.prototype value could surface here and get
    // copied into the merged result.
    const existing = utils_hasOwnProperty(result, targetKey) ? result[targetKey] : undefined;
    if (isPlainObject(existing) && isPlainObject(val)) {
      result[targetKey] = merge(existing, val);
    } else if (isPlainObject(val)) {
      result[targetKey] = merge({}, val);
    } else if (isArray(val)) {
      result[targetKey] = val.slice();
    } else if (!skipUndefined || !isUndefined(val)) {
      result[targetKey] = val;
    }
  };

  for (let i = 0, l = objs.length; i < l; i++) {
    const source = objs[i];
    if (!source || isBuffer(source)) {
      continue;
    }

    forEach(source, assignValue);

    if (typeof source !== 'object' || isArray(source)) {
      continue;
    }

    const symbols = Object.getOwnPropertySymbols(source);
    for (let j = 0; j < symbols.length; j++) {
      const symbol = symbols[j];
      if (propertyIsEnumerable.call(source, symbol)) {
        assignValue(source[symbol], symbol);
      }
    }
  }
  return result;
}

/**
 * Extends object a by mutably adding to it the properties of object b.
 *
 * @param {Object} a The object to be extended
 * @param {Object} b The object to copy properties from
 * @param {Object} thisArg The object to bind function to
 *
 * @param {Object} [options]
 * @param {Boolean} [options.allOwnKeys]
 * @returns {Object} The resulting value of object a
 */
const extend = (a, b, thisArg, { allOwnKeys } = {}) => {
  forEach(
    b,
    (val, key) => {
      if (thisArg && isFunction(val)) {
        Object.defineProperty(a, key, {
          // Null-proto descriptor so a polluted Object.prototype.get cannot
          // hijack defineProperty's accessor-vs-data resolution.
          __proto__: null,
          value: bind(val, thisArg),
          writable: true,
          enumerable: true,
          configurable: true,
        });
      } else {
        Object.defineProperty(a, key, {
          __proto__: null,
          value: val,
          writable: true,
          enumerable: true,
          configurable: true,
        });
      }
    },
    { allOwnKeys }
  );
  return a;
};

/**
 * Remove byte order marker. This catches EF BB BF (the UTF-8 BOM)
 *
 * @param {string} content with BOM
 *
 * @returns {string} content value without BOM
 */
const stripBOM = (content) => {
  if (content.charCodeAt(0) === 0xfeff) {
    content = content.slice(1);
  }
  return content;
};

/**
 * Inherit the prototype methods from one constructor into another
 * @param {function} constructor
 * @param {function} superConstructor
 * @param {object} [props]
 * @param {object} [descriptors]
 *
 * @returns {void}
 */
const inherits = (constructor, superConstructor, props, descriptors) => {
  constructor.prototype = Object.create(superConstructor.prototype, descriptors);
  Object.defineProperty(constructor.prototype, 'constructor', {
    __proto__: null,
    value: constructor,
    writable: true,
    enumerable: false,
    configurable: true,
  });
  Object.defineProperty(constructor, 'super', {
    __proto__: null,
    value: superConstructor.prototype,
  });
  props && Object.assign(constructor.prototype, props);
};

/**
 * Resolve object with deep prototype chain to a flat object
 * @param {Object} sourceObj source object
 * @param {Object} [destObj]
 * @param {Function|Boolean} [filter]
 * @param {Function} [propFilter]
 *
 * @returns {Object}
 */
const toFlatObject = (sourceObj, destObj, filter, propFilter) => {
  let props;
  let i;
  let prop;
  const merged = {};

  destObj = destObj || {};
  // eslint-disable-next-line no-eq-null,eqeqeq
  if (sourceObj == null) return destObj;

  do {
    props = Object.getOwnPropertyNames(sourceObj);
    i = props.length;
    while (i-- > 0) {
      prop = props[i];
      if ((!propFilter || propFilter(prop, sourceObj, destObj)) && !merged[prop]) {
        destObj[prop] = sourceObj[prop];
        merged[prop] = true;
      }
    }
    sourceObj = filter !== false && getPrototypeOf(sourceObj);
  } while (sourceObj && (!filter || filter(sourceObj, destObj)) && sourceObj !== Object.prototype);

  return destObj;
};

/**
 * Determines whether a string ends with the characters of a specified string
 *
 * @param {String} str
 * @param {String} searchString
 * @param {Number} [position= 0]
 *
 * @returns {boolean}
 */
const endsWith = (str, searchString, position) => {
  str = String(str);
  if (position === undefined || position > str.length) {
    position = str.length;
  }
  position -= searchString.length;
  const lastIndex = str.indexOf(searchString, position);
  return lastIndex !== -1 && lastIndex === position;
};

/**
 * Returns new array from array like object or null if failed
 *
 * @param {*} [thing]
 *
 * @returns {?Array}
 */
const toArray = (thing) => {
  if (!thing) return null;
  if (isArray(thing)) return thing;
  let i = thing.length;
  if (!isNumber(i)) return null;
  const arr = new Array(i);
  while (i-- > 0) {
    arr[i] = thing[i];
  }
  return arr;
};

/**
 * Checking if the Uint8Array exists and if it does, it returns a function that checks if the
 * thing passed in is an instance of Uint8Array
 *
 * @param {TypedArray}
 *
 * @returns {Array}
 */
// eslint-disable-next-line func-names
const isTypedArray = ((TypedArray) => {
  // eslint-disable-next-line func-names
  return (thing) => {
    return TypedArray && thing instanceof TypedArray;
  };
})(typeof Uint8Array !== 'undefined' && getPrototypeOf(Uint8Array));

/**
 * For each entry in the object, call the function with the key and value.
 *
 * @param {Object<any, any>} obj - The object to iterate over.
 * @param {Function} fn - The function to call for each entry.
 *
 * @returns {void}
 */
const forEachEntry = (obj, fn) => {
  const generator = obj && obj[iterator];

  const _iterator = generator.call(obj);

  let result;

  while ((result = _iterator.next()) && !result.done) {
    const pair = result.value;
    fn.call(obj, pair[0], pair[1]);
  }
};

/**
 * It takes a regular expression and a string, and returns an array of all the matches
 *
 * @param {string} regExp - The regular expression to match against.
 * @param {string} str - The string to search.
 *
 * @returns {Array<boolean>}
 */
const matchAll = (regExp, str) => {
  let matches;
  const arr = [];

  while ((matches = regExp.exec(str)) !== null) {
    arr.push(matches);
  }

  return arr;
};

/* Checking if the kindOfTest function returns true when passed an HTMLFormElement. */
const isHTMLForm = kindOfTest('HTMLFormElement');

const toCamelCase = (str) => {
  return str.toLowerCase().replace(/[-_\s]([a-z\d])(\w*)/g, function replacer(m, p1, p2) {
    return p1.toUpperCase() + p2;
  });
};

const { propertyIsEnumerable } = Object.prototype;

/**
 * Determine if a value is a RegExp object
 *
 * @param {*} val The value to test
 *
 * @returns {boolean} True if value is a RegExp object, otherwise false
 */
const isRegExp = kindOfTest('RegExp');

const reduceDescriptors = (obj, reducer) => {
  const descriptors = Object.getOwnPropertyDescriptors(obj);
  const reducedDescriptors = {};

  forEach(descriptors, (descriptor, name) => {
    let ret;
    if ((ret = reducer(descriptor, name, obj)) !== false) {
      reducedDescriptors[name] = ret || descriptor;
    }
  });

  Object.defineProperties(obj, reducedDescriptors);
};

/**
 * Makes all methods read-only
 * @param {Object} obj
 */

const freezeMethods = (obj) => {
  reduceDescriptors(obj, (descriptor, name) => {
    // skip restricted props in strict mode
    if (isFunction(obj) && ['arguments', 'caller', 'callee'].includes(name)) {
      return false;
    }

    const value = obj[name];

    if (!isFunction(value)) return;

    descriptor.enumerable = false;

    if ('writable' in descriptor) {
      descriptor.writable = false;
      return;
    }

    if (!descriptor.set) {
      descriptor.set = () => {
        throw Error("Can not rewrite read-only method '" + name + "'");
      };
    }
  });
};

/**
 * Converts an array or a delimited string into an object set with values as keys and true as values.
 * Useful for fast membership checks.
 *
 * @param {Array|string} arrayOrString - The array or string to convert.
 * @param {string} delimiter - The delimiter to use if input is a string.
 * @returns {Object} An object with keys from the array or string, values set to true.
 */
const toObjectSet = (arrayOrString, delimiter) => {
  const obj = {};

  const define = (arr) => {
    arr.forEach((value) => {
      obj[value] = true;
    });
  };

  isArray(arrayOrString) ? define(arrayOrString) : define(String(arrayOrString).split(delimiter));

  return obj;
};

const noop = () => {};

const toFiniteNumber = (value, defaultValue) => {
  return value != null && Number.isFinite((value = +value)) ? value : defaultValue;
};

/**
 * If the thing is a FormData object, return true, otherwise return false.
 *
 * @param {unknown} thing - The thing to check.
 *
 * @returns {boolean}
 */
function isSpecCompliantForm(thing) {
  return !!(
    thing &&
    isFunction(thing.append) &&
    thing[toStringTag] === 'FormData' &&
    thing[iterator]
  );
}

/**
 * Recursively converts an object to a JSON-compatible object, handling circular references and Buffers.
 *
 * @param {Object} obj - The object to convert.
 * @returns {Object} The JSON-compatible object.
 */
const toJSONObject = (obj) => {
  const visited = new WeakSet();

  const visit = (source) => {
    if (isObject(source)) {
      if (visited.has(source)) {
        return;
      }

      //Buffer check
      if (isBuffer(source)) {
        return source;
      }

      if (!('toJSON' in source)) {
        // add-on descent / delete-on-ascent: preserves path semantics, so DAG nodes serialise at every occurrence (see #7230).
        visited.add(source);
        const target = isArray(source) ? [] : {};

        forEach(source, (value, key) => {
          const reducedValue = visit(value);
          !isUndefined(reducedValue) && (target[key] = reducedValue);
        });

        visited.delete(source);

        return target;
      }
    }

    return source;
  };

  return visit(obj);
};

/**
 * Determines if a value is an async function.
 *
 * @param {*} thing - The value to test.
 * @returns {boolean} True if value is an async function, otherwise false.
 */
const isAsyncFn = kindOfTest('AsyncFunction');

/**
 * Determines if a value is thenable (has then and catch methods).
 *
 * @param {*} thing - The value to test.
 * @returns {boolean} True if value is thenable, otherwise false.
 */
const isThenable = (thing) =>
  thing &&
  (isObject(thing) || isFunction(thing)) &&
  isFunction(thing.then) &&
  isFunction(thing.catch);

// original code
// https://github.com/DigitalBrainJS/AxiosPromise/blob/16deab13710ec09779922131f3fa5954320f83ab/lib/utils.js#L11-L34

/**
 * Provides a cross-platform setImmediate implementation.
 * Uses native setImmediate if available, otherwise falls back to postMessage or setTimeout.
 *
 * @param {boolean} setImmediateSupported - Whether setImmediate is supported.
 * @param {boolean} postMessageSupported - Whether postMessage is supported.
 * @returns {Function} A function to schedule a callback asynchronously.
 */
const _setImmediate = ((setImmediateSupported, postMessageSupported) => {
  if (setImmediateSupported) {
    return setImmediate;
  }

  return postMessageSupported
    ? ((token, callbacks) => {
        _global.addEventListener(
          'message',
          ({ source, data }) => {
            if (source === _global && data === token) {
              callbacks.length && callbacks.shift()();
            }
          },
          false
        );

        return (cb) => {
          callbacks.push(cb);
          _global.postMessage(token, '*');
        };
      })(`axios@${Math.random()}`, [])
    : (cb) => setTimeout(cb);
})(typeof setImmediate === 'function', isFunction(_global.postMessage));

/**
 * Schedules a microtask or asynchronous callback as soon as possible.
 * Uses queueMicrotask if available, otherwise falls back to process.nextTick or _setImmediate.
 *
 * @type {Function}
 */
const asap =
  typeof queueMicrotask !== 'undefined'
    ? queueMicrotask.bind(_global)
    : (typeof process !== 'undefined' && process.nextTick) || _setImmediate;

// *********************

const isIterable = (thing) => thing != null && isFunction(thing[iterator]);

/**
 * Determine if a value is iterable via an iterator that is NOT sourced solely
 * from a polluted Object.prototype. Use this instead of `isIterable` whenever
 * the iterable comes from untrusted input (e.g. user-supplied header sources),
 * so `Object.prototype[Symbol.iterator] = ...` cannot turn an ordinary object
 * into an attacker-controlled entries iterator.
 *
 * @param {*} thing The value to test
 *
 * @returns {boolean} True if value has a non-polluted iterator
 */
const isSafeIterable = (thing) =>
  thing != null && hasOwnInPrototypeChain(thing, iterator) && isIterable(thing);

/* harmony default export */ const utils = ({
  isArray,
  isArrayBuffer,
  isBuffer,
  isFormData,
  isArrayBufferView,
  isString,
  isNumber,
  isBoolean,
  isObject,
  isPlainObject,
  isEmptyObject,
  isReadableStream,
  isRequest,
  isResponse: utils_isResponse,
  isHeaders,
  isUndefined,
  isDate,
  isFile,
  isReactNativeBlob,
  isReactNative,
  isBlob,
  isRegExp,
  isFunction,
  isStream,
  isURLSearchParams,
  isTypedArray,
  isFileList,
  forEach,
  merge,
  extend,
  trim,
  stripBOM,
  inherits,
  toFlatObject,
  kindOf,
  kindOfTest,
  endsWith,
  toArray,
  forEachEntry,
  matchAll,
  isHTMLForm,
  hasOwnProperty: utils_hasOwnProperty,
  hasOwnProp: utils_hasOwnProperty, // an alias to avoid ESLint no-prototype-builtins detection
  hasOwnInPrototypeChain,
  getSafeProp,
  reduceDescriptors,
  freezeMethods,
  toObjectSet,
  toCamelCase,
  noop,
  toFiniteNumber,
  findKey,
  global: _global,
  isContextDefined,
  isSpecCompliantForm,
  toJSONObject,
  isAsyncFn,
  isThenable,
  setImmediate: _setImmediate,
  asap,
  isIterable,
  isSafeIterable,
});

;// ./node_modules/axios/lib/helpers/parseHeaders.js




// RawAxiosHeaders whose duplicates are ignored by node
// c.f. https://nodejs.org/api/http.html#http_message_headers
const ignoreDuplicateOf = utils.toObjectSet([
  'age',
  'authorization',
  'content-length',
  'content-type',
  'etag',
  'expires',
  'from',
  'host',
  'if-modified-since',
  'if-unmodified-since',
  'last-modified',
  'location',
  'max-forwards',
  'proxy-authorization',
  'referer',
  'retry-after',
  'user-agent',
]);

/**
 * Parse headers into an object
 *
 * ```
 * Date: Wed, 27 Aug 2014 08:58:49 GMT
 * Content-Type: application/json
 * Connection: keep-alive
 * Transfer-Encoding: chunked
 * ```
 *
 * @param {String} rawHeaders Headers needing to be parsed
 *
 * @returns {Object} Headers parsed into an object
 */
/* harmony default export */ const parseHeaders = ((rawHeaders) => {
  const parsed = {};
  let key;
  let val;
  let i;

  rawHeaders &&
    rawHeaders.split('\n').forEach(function parser(line) {
      i = line.indexOf(':');
      key = line.substring(0, i).trim().toLowerCase();
      val = line.substring(i + 1).trim();

      if (!key || (parsed[key] && ignoreDuplicateOf[key])) {
        return;
      }

      if (key === 'set-cookie') {
        if (parsed[key]) {
          parsed[key].push(val);
        } else {
          parsed[key] = [val];
        }
      } else {
        parsed[key] = parsed[key] ? parsed[key] + ', ' + val : val;
      }
    });

  return parsed;
});
__webpack_require__.dn(parseHeaders);

;// ./node_modules/axios/lib/helpers/sanitizeHeaderValue.js




function trimSPorHTAB(str) {
  let start = 0;
  let end = str.length;

  while (start < end) {
    const code = str.charCodeAt(start);

    if (code !== 0x09 && code !== 0x20) {
      break;
    }

    start += 1;
  }

  while (end > start) {
    const code = str.charCodeAt(end - 1);

    if (code !== 0x09 && code !== 0x20) {
      break;
    }

    end -= 1;
  }

  return start === 0 && end === str.length ? str : str.slice(start, end);
}

// The control-code ranges are intentional: header sanitization strips C0/DEL bytes.
// eslint-disable-next-line no-control-regex
const INVALID_UNICODE_HEADER_VALUE_CHARS = new RegExp('[\\u0000-\\u0008\\u000a-\\u001f\\u007f]+', 'g');
// eslint-disable-next-line no-control-regex
const INVALID_BYTE_STRING_HEADER_VALUE_CHARS = new RegExp('[^\\u0009\\u0020-\\u007e\\u0080-\\u00ff]+', 'g');

function sanitizeValue(value, invalidChars) {
  if (utils.isArray(value)) {
    return value.map((item) => sanitizeValue(item, invalidChars));
  }

  return trimSPorHTAB(String(value).replace(invalidChars, ''));
}

const sanitizeHeaderValue = (value) =>
  sanitizeValue(value, INVALID_UNICODE_HEADER_VALUE_CHARS);

const sanitizeByteStringHeaderValue = (value) =>
  sanitizeValue(value, INVALID_BYTE_STRING_HEADER_VALUE_CHARS);

function toByteStringHeaderObject(headers) {
  const byteStringHeaders = Object.create(null);

  utils.forEach(headers.toJSON(), (value, header) => {
    byteStringHeaders[header] = sanitizeByteStringHeaderValue(value);
  });

  return byteStringHeaders;
}

;// ./node_modules/axios/lib/core/AxiosHeaders.js






const $internals = Symbol('internals');

function normalizeHeader(header) {
  return header && String(header).trim().toLowerCase();
}

function normalizeValue(value) {
  if (value === false || value == null) {
    return value;
  }

  return utils.isArray(value) ? value.map(normalizeValue) : sanitizeHeaderValue(String(value));
}

function parseTokens(str) {
  const tokens = Object.create(null);
  const tokensRE = /([^\s,;=]+)\s*(?:=\s*([^,;]+))?/g;
  let match;

  while ((match = tokensRE.exec(str))) {
    tokens[match[1]] = match[2];
  }

  return tokens;
}

const isValidHeaderName = (str) => /^[-_a-zA-Z0-9^`|~,!#$%&'*+.]+$/.test(str.trim());

function matchHeaderValue(context, value, header, filter, isHeaderNameFilter) {
  if (utils.isFunction(filter)) {
    return filter.call(this, value, header);
  }

  if (isHeaderNameFilter) {
    value = header;
  }

  if (!utils.isString(value)) return;

  if (utils.isString(filter)) {
    return value.indexOf(filter) !== -1;
  }

  if (utils.isRegExp(filter)) {
    return filter.test(value);
  }
}

function formatHeader(header) {
  return header
    .trim()
    .toLowerCase()
    .replace(/([a-z\d])(\w*)/g, (w, char, str) => {
      return char.toUpperCase() + str;
    });
}

function buildAccessors(obj, header) {
  const accessorName = utils.toCamelCase(' ' + header);

  ['get', 'set', 'has'].forEach((methodName) => {
    Object.defineProperty(obj, methodName + accessorName, {
      // Null-proto descriptor so a polluted Object.prototype.get cannot turn
      // this data descriptor into an accessor descriptor on the way in.
      __proto__: null,
      value: function (arg1, arg2, arg3) {
        return this[methodName].call(this, header, arg1, arg2, arg3);
      },
      configurable: true,
    });
  });
}

class AxiosHeaders {
  constructor(headers) {
    headers && this.set(headers);
  }

  set(header, valueOrRewrite, rewrite) {
    const self = this;

    function setHeader(_value, _header, _rewrite) {
      const lHeader = normalizeHeader(_header);

      if (!lHeader) {
        return;
      }

      const key = utils.findKey(self, lHeader);

      if (
        !key ||
        self[key] === undefined ||
        _rewrite === true ||
        (_rewrite === undefined && self[key] !== false)
      ) {
        self[key || _header] = normalizeValue(_value);
      }
    }

    const setHeaders = (headers, _rewrite) =>
      utils.forEach(headers, (_value, _header) => setHeader(_value, _header, _rewrite));

    if (utils.isPlainObject(header) || header instanceof this.constructor) {
      setHeaders(header, valueOrRewrite);
    } else if (utils.isString(header) && (header = header.trim()) && !isValidHeaderName(header)) {
      setHeaders(parseHeaders(header), valueOrRewrite);
    } else if (utils.isObject(header) && utils.isSafeIterable(header)) {
      let obj = Object.create(null),
        dest,
        key;
      for (const entry of header) {
        if (!utils.isArray(entry)) {
          throw new TypeError('Object iterator must return a key-value pair');
        }

        key = entry[0];

        if (utils.hasOwnProp(obj, key)) {
          dest = obj[key];
          obj[key] = utils.isArray(dest) ? [...dest, entry[1]] : [dest, entry[1]];
        } else {
          obj[key] = entry[1];
        }
      }

      setHeaders(obj, valueOrRewrite);
    } else {
      header != null && setHeader(valueOrRewrite, header, rewrite);
    }

    return this;
  }

  get(header, parser) {
    header = normalizeHeader(header);

    if (header) {
      const key = utils.findKey(this, header);

      if (key) {
        const value = this[key];

        if (!parser) {
          return value;
        }

        if (parser === true) {
          return parseTokens(value);
        }

        if (utils.isFunction(parser)) {
          return parser.call(this, value, key);
        }

        if (utils.isRegExp(parser)) {
          return parser.exec(value);
        }

        throw new TypeError('parser must be boolean|regexp|function');
      }
    }
  }

  has(header, matcher) {
    header = normalizeHeader(header);

    if (header) {
      const key = utils.findKey(this, header);

      return !!(
        key &&
        this[key] !== undefined &&
        (!matcher || matchHeaderValue(this, this[key], key, matcher))
      );
    }

    return false;
  }

  delete(header, matcher) {
    const self = this;
    let deleted = false;

    function deleteHeader(_header) {
      _header = normalizeHeader(_header);

      if (_header) {
        const key = utils.findKey(self, _header);

        if (key && (!matcher || matchHeaderValue(self, self[key], key, matcher))) {
          delete self[key];

          deleted = true;
        }
      }
    }

    if (utils.isArray(header)) {
      header.forEach(deleteHeader);
    } else {
      deleteHeader(header);
    }

    return deleted;
  }

  clear(matcher) {
    const keys = Object.keys(this);
    let i = keys.length;
    let deleted = false;

    while (i--) {
      const key = keys[i];
      if (!matcher || matchHeaderValue(this, this[key], key, matcher, true)) {
        delete this[key];
        deleted = true;
      }
    }

    return deleted;
  }

  normalize(format) {
    const self = this;
    const headers = {};

    utils.forEach(this, (value, header) => {
      const key = utils.findKey(headers, header);

      if (key) {
        self[key] = normalizeValue(value);
        delete self[header];
        return;
      }

      const normalized = format ? formatHeader(header) : String(header).trim();

      if (normalized !== header) {
        delete self[header];
      }

      self[normalized] = normalizeValue(value);

      headers[normalized] = true;
    });

    return this;
  }

  concat(...targets) {
    return this.constructor.concat(this, ...targets);
  }

  toJSON(asStrings) {
    const obj = Object.create(null);

    utils.forEach(this, (value, header) => {
      value != null &&
        value !== false &&
        (obj[header] = asStrings && utils.isArray(value) ? value.join(', ') : value);
    });

    return obj;
  }

  [Symbol.iterator]() {
    return Object.entries(this.toJSON())[Symbol.iterator]();
  }

  toString() {
    return Object.entries(this.toJSON())
      .map(([header, value]) => header + ': ' + value)
      .join('\n');
  }

  getSetCookie() {
    return this.get('set-cookie') || [];
  }

  get [Symbol.toStringTag]() {
    return 'AxiosHeaders';
  }

  static from(thing) {
    return thing instanceof this ? thing : new this(thing);
  }

  static concat(first, ...targets) {
    const computed = new this(first);

    targets.forEach((target) => computed.set(target));

    return computed;
  }

  static accessor(header) {
    const internals =
      (this[$internals] =
      this[$internals] =
        {
          accessors: {},
        });

    const accessors = internals.accessors;
    const prototype = this.prototype;

    function defineAccessor(_header) {
      const lHeader = normalizeHeader(_header);

      if (!accessors[lHeader]) {
        buildAccessors(prototype, _header);
        accessors[lHeader] = true;
      }
    }

    utils.isArray(header) ? header.forEach(defineAccessor) : defineAccessor(header);

    return this;
  }
}

AxiosHeaders.accessor([
  'Content-Type',
  'Content-Length',
  'Accept',
  'Accept-Encoding',
  'User-Agent',
  'Authorization',
]);

// reserved names hotfix
utils.reduceDescriptors(AxiosHeaders.prototype, ({ value }, key) => {
  let mapped = key[0].toUpperCase() + key.slice(1); // map `set` => `Set`
  return {
    get: () => value,
    set(headerValue) {
      this[mapped] = headerValue;
    },
  };
});

utils.freezeMethods(AxiosHeaders);

/* harmony default export */ const core_AxiosHeaders = (AxiosHeaders);

;// ./node_modules/axios/lib/core/AxiosError.js





const REDACTED = '[REDACTED ****]';

function hasOwnOrPrototypeToJSON(source) {
  if (utils.hasOwnProp(source, 'toJSON')) {
    return true;
  }

  let prototype = Object.getPrototypeOf(source);

  while (prototype && prototype !== Object.prototype) {
    if (utils.hasOwnProp(prototype, 'toJSON')) {
      return true;
    }

    prototype = Object.getPrototypeOf(prototype);
  }

  return false;
}

// Build a plain-object snapshot of `config` and replace the value of any key
// (case-insensitive) listed in `redactKeys` with REDACTED. Walks through arrays
// and AxiosHeaders, and short-circuits on circular references.
function redactConfig(config, redactKeys) {
  const lowerKeys = new Set(redactKeys.map((k) => String(k).toLowerCase()));
  const seen = [];

  const visit = (source) => {
    if (source === null || typeof source !== 'object') return source;
    if (utils.isBuffer(source)) return source;
    if (seen.indexOf(source) !== -1) return undefined;

    if (source instanceof core_AxiosHeaders) {
      source = source.toJSON();
    }

    seen.push(source);

    let result;
    if (utils.isArray(source)) {
      result = [];
      source.forEach((v, i) => {
        const reducedValue = visit(v);
        if (!utils.isUndefined(reducedValue)) {
          result[i] = reducedValue;
        }
      });
    } else {
      if (!utils.isPlainObject(source) && hasOwnOrPrototypeToJSON(source)) {
        seen.pop();
        return source;
      }

      result = Object.create(null);
      for (const [key, value] of Object.entries(source)) {
        const reducedValue = lowerKeys.has(key.toLowerCase()) ? REDACTED : visit(value);
        if (!utils.isUndefined(reducedValue)) {
          result[key] = reducedValue;
        }
      }
    }

    seen.pop();
    return result;
  };

  return visit(config);
}

class AxiosError extends Error {
  static from(error, code, config, request, response, customProps) {
    const axiosError = new AxiosError(error.message, code || error.code, config, request, response);
    // Match native `Error` `cause` semantics: non-enumerable. The wrapped
    // error often carries circular internals (sockets, requests, agents), so
    // an enumerable `cause` makes structured loggers (pino/winston) and any
    // own-property walk throw "Converting circular structure to JSON".
    // Regression from #6982; see #7205. `__proto__: null` mirrors the
    // `message` descriptor below (prototype-pollution-safe descriptor).
    Object.defineProperty(axiosError, 'cause', {
      __proto__: null,
      value: error,
      writable: true,
      enumerable: false,
      configurable: true,
    });
    axiosError.name = error.name;

    // Preserve status from the original error if not already set from response
    if (error.status != null && axiosError.status == null) {
      axiosError.status = error.status;
    }

    customProps && Object.assign(axiosError, customProps);
    return axiosError;
  }

  /**
   * Create an Error with the specified message, config, error code, request and response.
   *
   * @param {string} message The error message.
   * @param {string} [code] The error code (for example, 'ECONNABORTED').
   * @param {Object} [config] The config.
   * @param {Object} [request] The request.
   * @param {Object} [response] The response.
   *
   * @returns {Error} The created error.
   */
  constructor(message, code, config, request, response) {
    super(message);

    // Make message enumerable to maintain backward compatibility
    // The native Error constructor sets message as non-enumerable,
    // but axios < v1.13.3 had it as enumerable
    Object.defineProperty(this, 'message', {
      // Null-proto descriptor so a polluted Object.prototype.get cannot turn
      // this data descriptor into an accessor descriptor on the way in.
      __proto__: null,
      value: message,
      enumerable: true,
      writable: true,
      configurable: true,
    });

    this.name = 'AxiosError';
    this.isAxiosError = true;
    code && (this.code = code);
    config && (this.config = config);
    request && (this.request = request);
    if (response) {
      this.response = response;
      this.status = response.status;
    }
  }

  toJSON() {
    // Opt-in redaction: when the request config carries a `redact` array, the
    // value of any matching key (case-insensitive, at any depth) is replaced
    // with REDACTED in the serialized snapshot. Undefined or empty leaves the
    // existing serialization behavior unchanged.
    const config = this.config;
    const redactKeys = config && utils.hasOwnProp(config, 'redact') ? config.redact : undefined;
    const serializedConfig =
      utils.isArray(redactKeys) && redactKeys.length > 0
        ? redactConfig(config, redactKeys)
        : utils.toJSONObject(config);

    return {
      // Standard
      message: this.message,
      name: this.name,
      // Microsoft
      description: this.description,
      number: this.number,
      // Mozilla
      fileName: this.fileName,
      lineNumber: this.lineNumber,
      columnNumber: this.columnNumber,
      stack: this.stack,
      // Axios
      config: serializedConfig,
      code: this.code,
      status: this.status,
    };
  }
}

// This can be changed to static properties as soon as the parser options in .eslint.cjs are updated.
AxiosError.ERR_BAD_OPTION_VALUE = 'ERR_BAD_OPTION_VALUE';
AxiosError.ERR_BAD_OPTION = 'ERR_BAD_OPTION';
AxiosError.ECONNABORTED = 'ECONNABORTED';
AxiosError.ETIMEDOUT = 'ETIMEDOUT';
AxiosError.ECONNREFUSED = 'ECONNREFUSED';
AxiosError.ERR_NETWORK = 'ERR_NETWORK';
AxiosError.ERR_FR_TOO_MANY_REDIRECTS = 'ERR_FR_TOO_MANY_REDIRECTS';
AxiosError.ERR_DEPRECATED = 'ERR_DEPRECATED';
AxiosError.ERR_BAD_RESPONSE = 'ERR_BAD_RESPONSE';
AxiosError.ERR_BAD_REQUEST = 'ERR_BAD_REQUEST';
AxiosError.ERR_CANCELED = 'ERR_CANCELED';
AxiosError.ERR_NOT_SUPPORT = 'ERR_NOT_SUPPORT';
AxiosError.ERR_INVALID_URL = 'ERR_INVALID_URL';
AxiosError.ERR_FORM_DATA_DEPTH_EXCEEDED = 'ERR_FORM_DATA_DEPTH_EXCEEDED';

/* harmony default export */ const core_AxiosError = (AxiosError);

;// ./node_modules/axios/lib/helpers/toFormData.js




// temporary hotfix to avoid circular references until AxiosURLSearchParams is refactored


// Default nesting limit shared with the inverse transform (formDataToJSON) so
// the FormData <-> JSON round-trip stays symmetric.
const DEFAULT_FORM_DATA_MAX_DEPTH = 100;

/**
 * Determines if the given thing is a array or js object.
 *
 * @param {string} thing - The object or array to be visited.
 *
 * @returns {boolean}
 */
function isVisitable(thing) {
  return utils.isPlainObject(thing) || utils.isArray(thing);
}

/**
 * It removes the brackets from the end of a string
 *
 * @param {string} key - The key of the parameter.
 *
 * @returns {string} the key without the brackets.
 */
function removeBrackets(key) {
  return utils.endsWith(key, '[]') ? key.slice(0, -2) : key;
}

/**
 * It takes a path, a key, and a boolean, and returns a string
 *
 * @param {string} path - The path to the current key.
 * @param {string} key - The key of the current object being iterated over.
 * @param {string} dots - If true, the key will be rendered with dots instead of brackets.
 *
 * @returns {string} The path to the current key.
 */
function renderKey(path, key, dots) {
  if (!path) return key;
  return path
    .concat(key)
    .map(function each(token, i) {
      // eslint-disable-next-line no-param-reassign
      token = removeBrackets(token);
      return !dots && i ? '[' + token + ']' : token;
    })
    .join(dots ? '.' : '');
}

/**
 * If the array is an array and none of its elements are visitable, then it's a flat array.
 *
 * @param {Array<any>} arr - The array to check
 *
 * @returns {boolean}
 */
function isFlatArray(arr) {
  return utils.isArray(arr) && !arr.some(isVisitable);
}

const predicates = utils.toFlatObject(utils, {}, null, function filter(prop) {
  return /^is[A-Z]/.test(prop);
});

/**
 * Convert a data object to FormData
 *
 * @param {Object} obj
 * @param {?Object} [formData]
 * @param {?Object} [options]
 * @param {Function} [options.visitor]
 * @param {Boolean} [options.metaTokens = true]
 * @param {Boolean} [options.dots = false]
 * @param {?Boolean} [options.indexes = false]
 *
 * @returns {Object}
 **/

/**
 * It converts an object into a FormData object
 *
 * @param {Object<any, any>} obj - The object to convert to form data.
 * @param {string} formData - The FormData object to append to.
 * @param {Object<string, any>} options
 *
 * @returns
 */
function toFormData(obj, formData, options) {
  if (!utils.isObject(obj)) {
    throw new TypeError('target must be an object');
  }

  // eslint-disable-next-line no-param-reassign
  formData = formData || new ((/* inlined export ["default"] */null) || FormData)();

  // eslint-disable-next-line no-param-reassign
  options = utils.toFlatObject(
    options,
    {
      metaTokens: true,
      dots: false,
      indexes: false,
    },
    false,
    function defined(option, source) {
      // eslint-disable-next-line no-eq-null,eqeqeq
      return !utils.isUndefined(source[option]);
    }
  );

  const metaTokens = options.metaTokens;
  // eslint-disable-next-line no-use-before-define
  const visitor = options.visitor || defaultVisitor;
  const dots = options.dots;
  const indexes = options.indexes;
  const _Blob = options.Blob || (typeof Blob !== 'undefined' && Blob);
  const maxDepth = options.maxDepth === undefined ? DEFAULT_FORM_DATA_MAX_DEPTH : options.maxDepth;
  const useBlob = _Blob && utils.isSpecCompliantForm(formData);
  const stack = [];

  if (!utils.isFunction(visitor)) {
    throw new TypeError('visitor must be a function');
  }

  function convertValue(value) {
    if (value === null) return '';

    if (utils.isDate(value)) {
      return value.toISOString();
    }

    if (utils.isBoolean(value)) {
      return value.toString();
    }

    if (!useBlob && utils.isBlob(value)) {
      throw new core_AxiosError('Blob is not supported. Use a Buffer instead.');
    }

    if (utils.isArrayBuffer(value) || utils.isTypedArray(value)) {
      if (useBlob && typeof _Blob === 'function') {
        return new _Blob([value]);
      }
      if (typeof Buffer !== 'undefined') {
        return Buffer.from(value);
      }
      throw new core_AxiosError('Blob is not supported. Use a Buffer instead.', core_AxiosError.ERR_NOT_SUPPORT);
    }

    return value;
  }

  function throwIfMaxDepthExceeded(depth) {
    if (depth > maxDepth) {
      throw new core_AxiosError(
        'Object is too deeply nested (' + depth + ' levels). Max depth: ' + maxDepth,
        core_AxiosError.ERR_FORM_DATA_DEPTH_EXCEEDED
      );
    }
  }

  function stringifyWithDepthLimit(value, depth) {
    if (maxDepth === Infinity) {
      return JSON.stringify(value);
    }

    const ancestors = [];

    return JSON.stringify(value, function limitDepth(_key, currentValue) {
      if (!utils.isObject(currentValue)) {
        return currentValue;
      }

      while (ancestors.length && ancestors[ancestors.length - 1] !== this) {
        ancestors.pop();
      }

      ancestors.push(currentValue);
      throwIfMaxDepthExceeded(depth + ancestors.length - 1);

      return currentValue;
    });
  }

  /**
   * Default visitor.
   *
   * @param {*} value
   * @param {String|Number} key
   * @param {Array<String|Number>} path
   * @this {FormData}
   *
   * @returns {boolean} return true to visit the each prop of the value recursively
   */
  function defaultVisitor(value, key, path) {
    let arr = value;

    if (utils.isReactNative(formData) && utils.isReactNativeBlob(value)) {
      formData.append(renderKey(path, key, dots), convertValue(value));
      return false;
    }

    if (value && !path && typeof value === 'object') {
      if (utils.endsWith(key, '{}')) {
        // eslint-disable-next-line no-param-reassign
        key = metaTokens ? key : key.slice(0, -2);
        // eslint-disable-next-line no-param-reassign
        value = stringifyWithDepthLimit(value, 1);
      } else if (
        (utils.isArray(value) && isFlatArray(value)) ||
        ((utils.isFileList(value) || utils.endsWith(key, '[]')) && (arr = utils.toArray(value)))
      ) {
        // eslint-disable-next-line no-param-reassign
        key = removeBrackets(key);

        arr.forEach(function each(el, index) {
          !(utils.isUndefined(el) || el === null) &&
            formData.append(
              // eslint-disable-next-line no-nested-ternary
              indexes === true
                ? renderKey([key], index, dots)
                : indexes === null
                  ? key
                  : key + '[]',
              convertValue(el)
            );
        });
        return false;
      }
    }

    if (isVisitable(value)) {
      return true;
    }

    formData.append(renderKey(path, key, dots), convertValue(value));

    return false;
  }

  const exposedHelpers = Object.assign(predicates, {
    defaultVisitor,
    convertValue,
    isVisitable,
  });

  function build(value, path, depth = 0) {
    if (utils.isUndefined(value)) return;

    throwIfMaxDepthExceeded(depth);

    if (stack.indexOf(value) !== -1) {
      throw new Error('Circular reference detected in ' + path.join('.'));
    }

    stack.push(value);

    utils.forEach(value, function each(el, key) {
      const result =
        !(utils.isUndefined(el) || el === null) &&
        visitor.call(formData, el, utils.isString(key) ? key.trim() : key, path, exposedHelpers);

      if (result === true) {
        build(el, path ? path.concat(key) : [key], depth + 1);
      }
    });

    stack.pop();
  }

  if (!utils.isObject(obj)) {
    throw new TypeError('data must be an object');
  }

  build(obj);

  return formData;
}

/* harmony default export */ const helpers_toFormData = (toFormData);

;// ./node_modules/axios/lib/helpers/AxiosURLSearchParams.js




/**
 * It encodes a string by replacing all characters that are not in the unreserved set with
 * their percent-encoded equivalents
 *
 * @param {string} str - The string to encode.
 *
 * @returns {string} The encoded string.
 */
function encode(str) {
  const charMap = {
    '!': '%21',
    "'": '%27',
    '(': '%28',
    ')': '%29',
    '~': '%7E',
    '%20': '+',
  };
  return encodeURIComponent(str).replace(/[!'()~]|%20/g, function replacer(match) {
    return charMap[match];
  });
}

/**
 * It takes a params object and converts it to a FormData object
 *
 * @param {Object<string, any>} params - The parameters to be converted to a FormData object.
 * @param {Object<string, any>} options - The options object passed to the Axios constructor.
 *
 * @returns {void}
 */
function AxiosURLSearchParams(params, options) {
  this._pairs = [];

  params && helpers_toFormData(params, this, options);
}

const AxiosURLSearchParams_prototype = AxiosURLSearchParams.prototype;

AxiosURLSearchParams_prototype.append = function append(name, value) {
  this._pairs.push([name, value]);
};

AxiosURLSearchParams_prototype.toString = function toString(encoder) {
  const _encode = encoder
    ? (value) => encoder.call(this, value, encode)
    : encode;

  return this._pairs
    .map(function each(pair) {
      return _encode(pair[0]) + '=' + _encode(pair[1]);
    }, '')
    .join('&');
};

/* harmony default export */ const helpers_AxiosURLSearchParams = (AxiosURLSearchParams);

;// ./node_modules/axios/lib/helpers/buildURL.js





/**
 * It replaces URL-encoded forms of `:`, `$`, `,`, and spaces with
 * their plain counterparts (`:`, `$`, `,`, `+`).
 *
 * @param {string} val The value to be encoded.
 *
 * @returns {string} The encoded value.
 */
function buildURL_encode(val) {
  return encodeURIComponent(val)
    .replace(/%3A/gi, ':')
    .replace(/%24/g, '$')
    .replace(/%2C/gi, ',')
    .replace(/%20/g, '+');
}

/**
 * Build a URL by appending params to the end
 *
 * @param {string} url The base of the url (e.g., http://www.google.com)
 * @param {object} [params] The params to be appended
 * @param {?(object|Function)} options
 *
 * @returns {string} The formatted url
 */
function buildURL(url, params, options) {
  if (!params) {
    return url;
  }
  url = url || '';

  const _options = utils.isFunction(options)
    ? {
        serialize: options,
      }
    : options;

  // Read serializer options pollution-safely: own properties and methods on a
  // class/template prototype are honored, but values injected onto a polluted
  // Object.prototype are ignored.
  const _encode = utils.getSafeProp(_options, 'encode') || buildURL_encode;
  const serializeFn = utils.getSafeProp(_options, 'serialize');

  let serializedParams;

  if (serializeFn) {
    serializedParams = serializeFn(params, _options);
  } else {
    serializedParams = utils.isURLSearchParams(params)
      ? params.toString()
      : new helpers_AxiosURLSearchParams(params, _options).toString(_encode);
  }

  if (serializedParams) {
    const hashmarkIndex = url.indexOf('#');

    if (hashmarkIndex !== -1) {
      url = url.slice(0, hashmarkIndex);
    }
    url += (url.indexOf('?') === -1 ? '?' : '&') + serializedParams;
  }

  return url;
}

;// ./node_modules/axios/lib/core/InterceptorManager.js




class InterceptorManager {
  constructor() {
    this.handlers = [];
  }

  /**
   * Add a new interceptor to the stack
   *
   * @param {Function} fulfilled The function to handle `then` for a `Promise`
   * @param {Function} rejected The function to handle `reject` for a `Promise`
   * @param {Object} options The options for the interceptor, synchronous and runWhen
   *
   * @return {Number} An ID used to remove interceptor later
   */
  use(fulfilled, rejected, options) {
    this.handlers.push({
      fulfilled,
      rejected,
      synchronous: options ? options.synchronous : false,
      runWhen: options ? options.runWhen : null,
    });
    return this.handlers.length - 1;
  }

  /**
   * Remove an interceptor from the stack
   *
   * @param {Number} id The ID that was returned by `use`
   *
   * @returns {void}
   */
  eject(id) {
    if (this.handlers[id]) {
      this.handlers[id] = null;
    }
  }

  /**
   * Clear all interceptors from the stack
   *
   * @returns {void}
   */
  clear() {
    if (this.handlers) {
      this.handlers = [];
    }
  }

  /**
   * Iterate over all the registered interceptors
   *
   * This method is particularly useful for skipping over any
   * interceptors that may have become `null` calling `eject`.
   *
   * @param {Function} fn The function to call for each interceptor
   *
   * @returns {void}
   */
  forEach(fn) {
    utils.forEach(this.handlers, function forEachHandler(h) {
      if (h !== null) {
        fn(h);
      }
    });
  }
}

/* harmony default export */ const core_InterceptorManager = (InterceptorManager);

;// ./node_modules/axios/lib/defaults/transitional.js


/* harmony default export */ const defaults_transitional = ({
  silentJSONParsing: true,
  forcedJSONParsing: true,
  clarifyTimeoutError: false,
  legacyInterceptorReqResOrdering: true,
  advertiseZstdAcceptEncoding: false,
  validateStatusUndefinedResolves: true,
});

;// ./node_modules/axios/lib/platform/browser/classes/URLSearchParams.js



/* harmony default export */ const classes_URLSearchParams = (typeof URLSearchParams !== 'undefined' ? URLSearchParams : helpers_AxiosURLSearchParams);

;// ./node_modules/axios/lib/platform/browser/classes/FormData.js


/* harmony default export */ const classes_FormData = (typeof FormData !== 'undefined' ? FormData : null);

;// ./node_modules/axios/lib/platform/browser/classes/Blob.js


/* harmony default export */ const classes_Blob = (typeof Blob !== 'undefined' ? Blob : null);

;// ./node_modules/axios/lib/platform/browser/index.js




/* harmony default export */ const browser = ({
  isBrowser: true,
  classes: {
    URLSearchParams: classes_URLSearchParams,
    FormData: classes_FormData,
    Blob: classes_Blob,
  },
  protocols: ['http', 'https', 'file', 'blob', 'url', 'data'],
});

;// ./node_modules/axios/lib/platform/common/utils.js
const hasBrowserEnv = typeof window !== 'undefined' && typeof document !== 'undefined';

const _navigator = (typeof navigator === 'object' && navigator) || undefined;

/**
 * Determine if we're running in a standard browser environment
 *
 * This allows axios to run in a web worker, and react-native.
 * Both environments support XMLHttpRequest, but not fully standard globals.
 *
 * web workers:
 *  typeof window -> undefined
 *  typeof document -> undefined
 *
 * react-native:
 *  navigator.product -> 'ReactNative'
 * nativescript
 *  navigator.product -> 'NativeScript' or 'NS'
 *
 * @returns {boolean}
 */
const hasStandardBrowserEnv =
  hasBrowserEnv &&
  (!_navigator || ['ReactNative', 'NativeScript', 'NS'].indexOf(_navigator.product) < 0);

/**
 * Determine if we're running in a standard browser webWorker environment
 *
 * Although the `isStandardBrowserEnv` method indicates that
 * `allows axios to run in a web worker`, the WebWorker will still be
 * filtered out due to its judgment standard
 * `typeof window !== 'undefined' && typeof document !== 'undefined'`.
 * This leads to a problem when axios post `FormData` in webWorker
 */
const hasStandardBrowserWebWorkerEnv = (() => {
  return (
    typeof WorkerGlobalScope !== 'undefined' &&
    // eslint-disable-next-line no-undef
    self instanceof WorkerGlobalScope &&
    typeof self.importScripts === 'function'
  );
})();

const origin = (hasBrowserEnv && window.location.href) || 'http://localhost';



;// ./node_modules/axios/lib/platform/index.js



/* harmony default export */ const platform = ({
  ...utils_namespaceObject,
  ...browser,
});

;// ./node_modules/axios/lib/helpers/toURLEncodedForm.js






function toURLEncodedForm(data, options) {
  return helpers_toFormData(data, new platform.classes.URLSearchParams(), {
    visitor: function (value, key, path, helpers) {
      if (platform.isNode && utils.isBuffer(value)) {
        this.append(key, value.toString('base64'));
        return false;
      }

      return helpers.defaultVisitor.apply(this, arguments);
    },
    ...options,
  });
}

;// ./node_modules/axios/lib/helpers/formDataToJSON.js






const MAX_DEPTH = (/* inlined export .DEFAULT_FORM_DATA_MAX_DEPTH */100);

function throwIfDepthExceeded(index) {
  if (index > MAX_DEPTH) {
    throw new core_AxiosError(
      'FormData field is too deeply nested (' + index + ' levels). Max depth: ' + MAX_DEPTH,
      core_AxiosError.ERR_FORM_DATA_DEPTH_EXCEEDED
    );
  }
}

/**
 * It takes a string like `foo[x][y][z]` and returns an array like `['foo', 'x', 'y', 'z']
 *
 * @param {string} name - The name of the property to get.
 *
 * @returns An array of strings.
 */
function parsePropPath(name) {
  // foo[x][y][z]
  // foo.x.y.z
  // foo-x-y-z
  // foo x y z
  const path = [];
  const pattern = /\w+|\[(\w*)]/g;
  let match;

  while ((match = pattern.exec(name)) !== null) {
    throwIfDepthExceeded(path.length);
    path.push(match[0] === '[]' ? '' : match[1] || match[0]);
  }

  return path;
}

/**
 * Convert an array to an object.
 *
 * @param {Array<any>} arr - The array to convert to an object.
 *
 * @returns An object with the same keys and values as the array.
 */
function arrayToObject(arr) {
  const obj = {};
  const keys = Object.keys(arr);
  let i;
  const len = keys.length;
  let key;
  for (i = 0; i < len; i++) {
    key = keys[i];
    obj[key] = arr[key];
  }
  return obj;
}

/**
 * It takes a FormData object and returns a JavaScript object
 *
 * @param {string} formData The FormData object to convert to JSON.
 *
 * @returns {Object<string, any> | null} The converted object.
 */
function formDataToJSON(formData) {
  function buildPath(path, value, target, index) {
    throwIfDepthExceeded(index);

    let name = path[index++];

    if (name === '__proto__') return true;

    const isNumericKey = Number.isFinite(+name);
    const isLast = index >= path.length;
    name = !name && utils.isArray(target) ? target.length : name;

    if (isLast) {
      if (utils.hasOwnProp(target, name)) {
        target[name] = utils.isArray(target[name])
          ? target[name].concat(value)
          : [target[name], value];
      } else {
        target[name] = value;
      }

      return !isNumericKey;
    }

    if (!utils.hasOwnProp(target, name) || !utils.isObject(target[name])) {
      target[name] = [];
    }

    const result = buildPath(path, value, target[name], index);

    if (result && utils.isArray(target[name])) {
      target[name] = arrayToObject(target[name]);
    }

    return !isNumericKey;
  }

  if (utils.isFormData(formData) && utils.isFunction(formData.entries)) {
    const obj = {};

    utils.forEachEntry(formData, (name, value) => {
      buildPath(parsePropPath(name), value, obj, 0);
    });

    return obj;
  }

  return null;
}

/* harmony default export */ const helpers_formDataToJSON = (formDataToJSON);

;// ./node_modules/axios/lib/defaults/index.js










const own = (obj, key) => (obj != null && utils.hasOwnProp(obj, key) ? obj[key] : undefined);

/**
 * It takes a string, tries to parse it, and if it fails, it returns the stringified version
 * of the input
 *
 * @param {any} rawValue - The value to be stringified.
 * @param {Function} parser - A function that parses a string into a JavaScript object.
 * @param {Function} encoder - A function that takes a value and returns a string.
 *
 * @returns {string} A stringified version of the rawValue.
 */
function stringifySafely(rawValue, parser, encoder) {
  if (utils.isString(rawValue)) {
    try {
      (parser || JSON.parse)(rawValue);
      return utils.trim(rawValue);
    } catch (e) {
      if (e.name !== 'SyntaxError') {
        throw e;
      }
    }
  }

  return (encoder || JSON.stringify)(rawValue);
}

const defaults = {
  transitional: defaults_transitional,

  adapter: ['xhr', 'http', 'fetch'],

  transformRequest: [
    function transformRequest(data, headers) {
      const contentType = headers.getContentType() || '';
      const hasJSONContentType = contentType.indexOf('application/json') > -1;
      const isObjectPayload = utils.isObject(data);

      if (isObjectPayload && utils.isHTMLForm(data)) {
        data = new FormData(data);
      }

      const isFormData = utils.isFormData(data);

      if (isFormData) {
        return hasJSONContentType ? JSON.stringify(helpers_formDataToJSON(data)) : data;
      }

      if (
        utils.isArrayBuffer(data) ||
        utils.isBuffer(data) ||
        utils.isStream(data) ||
        utils.isFile(data) ||
        utils.isBlob(data) ||
        utils.isReadableStream(data)
      ) {
        return data;
      }
      if (utils.isArrayBufferView(data)) {
        return data.buffer;
      }
      if (utils.isURLSearchParams(data)) {
        headers.setContentType('application/x-www-form-urlencoded;charset=utf-8', false);
        return data.toString();
      }

      let isFileList;

      if (isObjectPayload) {
        const formSerializer = own(this, 'formSerializer');
        if (contentType.indexOf('application/x-www-form-urlencoded') > -1) {
          return toURLEncodedForm(data, formSerializer).toString();
        }

        if (
          (isFileList = utils.isFileList(data)) ||
          contentType.indexOf('multipart/form-data') > -1
        ) {
          const env = own(this, 'env');
          const _FormData = env && env.FormData;

          return helpers_toFormData(
            isFileList ? { 'files[]': data } : data,
            _FormData && new _FormData(),
            formSerializer
          );
        }
      }

      if (isObjectPayload || hasJSONContentType) {
        headers.setContentType('application/json', false);
        return stringifySafely(data);
      }

      return data;
    },
  ],

  transformResponse: [
    function transformResponse(data) {
      const transitional = own(this, 'transitional') || defaults.transitional;
      const forcedJSONParsing = transitional && transitional.forcedJSONParsing;
      const responseType = own(this, 'responseType');
      const JSONRequested = responseType === 'json';

      if (utils.isResponse(data) || utils.isReadableStream(data)) {
        return data;
      }

      if (
        data &&
        utils.isString(data) &&
        ((forcedJSONParsing && !responseType) || JSONRequested)
      ) {
        const silentJSONParsing = transitional && transitional.silentJSONParsing;
        const strictJSONParsing = !silentJSONParsing && JSONRequested;

        try {
          return JSON.parse(data, own(this, 'parseReviver'));
        } catch (e) {
          if (strictJSONParsing) {
            if (e.name === 'SyntaxError') {
              throw core_AxiosError.from(e, core_AxiosError.ERR_BAD_RESPONSE, this, null, own(this, 'response'));
            }
            throw e;
          }
        }
      }

      return data;
    },
  ],

  /**
   * A timeout in milliseconds to abort a request. If set to 0 (default) a
   * timeout is not created.
   */
  timeout: 0,

  xsrfCookieName: 'XSRF-TOKEN',
  xsrfHeaderName: 'X-XSRF-TOKEN',

  maxContentLength: -1,
  maxBodyLength: -1,

  env: {
    FormData: platform.classes.FormData,
    Blob: platform.classes.Blob,
  },

  validateStatus: function validateStatus(status) {
    return status >= 200 && status < 300;
  },

  headers: {
    common: {
      Accept: 'application/json, text/plain, */*',
      'Content-Type': undefined,
    },
  },
};

utils.forEach(['delete', 'get', 'head', 'post', 'put', 'patch', 'query'], (method) => {
  defaults.headers[method] = {};
});

/* harmony default export */ const lib_defaults = (defaults);

;// ./node_modules/axios/lib/core/transformData.js






/**
 * Transform the data for a request or a response
 *
 * @param {Array|Function} fns A single function or Array of functions
 * @param {?Object} response The response object
 *
 * @returns {*} The resulting transformed data
 */
function transformData(fns, response) {
  const config = this || lib_defaults;
  const context = response || config;
  const headers = core_AxiosHeaders.from(context.headers);
  let data = context.data;

  utils.forEach(fns, function transform(fn) {
    data = fn.call(config, data, headers.normalize(), response ? response.status : undefined);
  });

  headers.normalize();

  return data;
}

;// ./node_modules/axios/lib/cancel/isCancel.js


function isCancel(value) {
  return !!(value && value.__CANCEL__);
}

;// ./node_modules/axios/lib/cancel/CanceledError.js




class CanceledError extends core_AxiosError {
  /**
   * A `CanceledError` is an object that is thrown when an operation is canceled.
   *
   * @param {string=} message The message.
   * @param {Object=} config The config.
   * @param {Object=} request The request.
   *
   * @returns {CanceledError} The created error.
   */
  constructor(message, config, request) {
    super(message == null ? 'canceled' : message, core_AxiosError.ERR_CANCELED, config, request);
    this.name = 'CanceledError';
    this.__CANCEL__ = true;
  }
}

/* harmony default export */ const cancel_CanceledError = (CanceledError);

;// ./node_modules/axios/lib/core/settle.js




/**
 * Resolve or reject a Promise based on response status.
 *
 * @param {Function} resolve A function that resolves the promise.
 * @param {Function} reject A function that rejects the promise.
 * @param {object} response The response.
 *
 * @returns {object} The response.
 */
function settle(resolve, reject, response) {
  const validateStatus = response.config.validateStatus;
  if (!response.status || !validateStatus || validateStatus(response.status)) {
    resolve(response);
  } else {
    reject(new core_AxiosError(
      'Request failed with status code ' + response.status,
      response.status >= 400 && response.status < 500 ? core_AxiosError.ERR_BAD_REQUEST : core_AxiosError.ERR_BAD_RESPONSE,
      response.config,
      response.request,
      response
    ));
  }
}

;// ./node_modules/axios/lib/helpers/parseProtocol.js


function parseProtocol(url) {
  const match = /^([-+\w]{1,25}):(?:\/\/)?/.exec(url);
  return (match && match[1]) || '';
}

;// ./node_modules/axios/lib/helpers/speedometer.js


/**
 * Calculate data maxRate
 * @param {Number} [samplesCount= 10]
 * @param {Number} [min= 1000]
 * @returns {Function}
 */
function speedometer(samplesCount, min) {
  samplesCount = samplesCount || 10;
  const bytes = new Array(samplesCount);
  const timestamps = new Array(samplesCount);
  let head = 0;
  let tail = 0;
  let firstSampleTS;

  min = min !== undefined ? min : 1000;

  return function push(chunkLength) {
    const now = Date.now();

    const startedAt = timestamps[tail];

    if (!firstSampleTS) {
      firstSampleTS = now;
    }

    bytes[head] = chunkLength;
    timestamps[head] = now;

    let i = tail;
    let bytesCount = 0;

    while (i !== head) {
      bytesCount += bytes[i++];
      i = i % samplesCount;
    }

    head = (head + 1) % samplesCount;

    if (head === tail) {
      tail = (tail + 1) % samplesCount;
    }

    if (now - firstSampleTS < min) {
      return;
    }

    const passed = startedAt && now - startedAt;

    return passed ? Math.round((bytesCount * 1000) / passed) : undefined;
  };
}

/* harmony default export */ const helpers_speedometer = (speedometer);

;// ./node_modules/axios/lib/helpers/throttle.js
/**
 * Throttle decorator
 * @param {Function} fn
 * @param {Number} freq
 * @return {Function}
 */
function throttle(fn, freq) {
  let timestamp = 0;
  let threshold = 1000 / freq;
  let lastArgs;
  let timer;

  const invoke = (args, now = Date.now()) => {
    timestamp = now;
    lastArgs = null;
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    fn(...args);
  };

  const throttled = (...args) => {
    const now = Date.now();
    const passed = now - timestamp;
    if (passed >= threshold) {
      invoke(args, now);
    } else {
      lastArgs = args;
      if (!timer) {
        timer = setTimeout(() => {
          timer = null;
          invoke(lastArgs);
        }, threshold - passed);
      }
    }
  };

  const flush = () => lastArgs && invoke(lastArgs);

  return [throttled, flush];
}

/* harmony default export */ const helpers_throttle = (throttle);

;// ./node_modules/axios/lib/helpers/progressEventReducer.js




const progressEventReducer = (listener, isDownloadStream, freq = 3) => {
  let bytesNotified = 0;
  const _speedometer = helpers_speedometer(50, 250);

  return helpers_throttle((e) => {
    if (!e || typeof e.loaded !== 'number') {
      return;
    }
    const rawLoaded = e.loaded;
    const total = e.lengthComputable ? e.total : undefined;
    const loaded = total != null ? Math.min(rawLoaded, total) : rawLoaded;
    const progressBytes = Math.max(0, loaded - bytesNotified);
    const rate = _speedometer(progressBytes);

    bytesNotified = Math.max(bytesNotified, loaded);

    const data = {
      loaded,
      total,
      progress: total ? loaded / total : undefined,
      bytes: progressBytes,
      rate: rate ? rate : undefined,
      estimated: rate && total ? (total - loaded) / rate : undefined,
      event: e,
      lengthComputable: total != null,
      [isDownloadStream ? 'download' : 'upload']: true,
    };

    listener(data);
  }, freq);
};

const progressEventDecorator = (total, throttled) => {
  const lengthComputable = total != null;

  return [
    (loaded) =>
      throttled[0]({
        lengthComputable,
        total,
        loaded,
      }),
    throttled[1],
  ];
};

const asyncDecorator =
  (fn) =>
  (...args) =>
    utils.asap(() => fn(...args));

;// ./node_modules/axios/lib/helpers/isURLSameOrigin.js


/* harmony default export */ const isURLSameOrigin = (platform.hasStandardBrowserEnv
  ? ((origin, isMSIE) => (url) => {
      url = new URL(url, platform.origin);

      return (
        origin.protocol === url.protocol &&
        origin.host === url.host &&
        (isMSIE || origin.port === url.port)
      );
    })(
      new URL(platform.origin),
      platform.navigator && /(msie|trident)/i.test(platform.navigator.userAgent)
    )
  : () => true);

;// ./node_modules/axios/lib/helpers/cookies.js



/* harmony default export */ const cookies = (platform.hasStandardBrowserEnv
  ? // Standard browser envs support document.cookie
    {
      write(name, value, expires, path, domain, secure, sameSite) {
        if (typeof document === 'undefined') return;

        const cookie = [`${name}=${encodeURIComponent(value)}`];

        if (utils.isNumber(expires)) {
          cookie.push(`expires=${new Date(expires).toUTCString()}`);
        }
        if (utils.isString(path)) {
          cookie.push(`path=${path}`);
        }
        if (utils.isString(domain)) {
          cookie.push(`domain=${domain}`);
        }
        if (secure === true) {
          cookie.push('secure');
        }
        if (utils.isString(sameSite)) {
          cookie.push(`SameSite=${sameSite}`);
        }

        document.cookie = cookie.join('; ');
      },

      read(name) {
        if (typeof document === 'undefined') return null;
        // Match name=value by splitting on the semicolon separator instead of building a
        // RegExp from `name` — interpolating an unescaped string into a RegExp would let
        // metacharacters (e.g. `.+?` in an attacker-influenced cookie name) cause ReDoS or
        // match the wrong cookie. Browsers may serialize cookie pairs as either ";" or
        // "; ", so ignore optional whitespace before each cookie name.
        const cookies = document.cookie.split(';');
        for (let i = 0; i < cookies.length; i++) {
          const cookie = cookies[i].replace(/^\s+/, '');
          const eq = cookie.indexOf('=');
          if (eq !== -1 && cookie.slice(0, eq) === name) {
            try {
              return decodeURIComponent(cookie.slice(eq + 1));
            } catch (e) {
              return cookie.slice(eq + 1);
            }
          }
        }
        return null;
      },

      remove(name) {
        this.write(name, '', Date.now() - 86400000, '/');
      },
    }
  : // Non-standard browser env (web workers, react-native) lack needed support.
    {
      write() {},
      read() {
        return null;
      },
      remove() {},
    });

;// ./node_modules/axios/lib/helpers/isAbsoluteURL.js


/**
 * Determines whether the specified URL is absolute
 *
 * @param {string} url The URL to test
 *
 * @returns {boolean} True if the specified URL is absolute, otherwise false
 */
function isAbsoluteURL(url) {
  // A URL is considered absolute if it begins with "<scheme>://" or "//" (protocol-relative URL).
  // RFC 3986 defines scheme name as a sequence of characters beginning with a letter and followed
  // by any combination of letters, digits, plus, period, or hyphen.
  if (typeof url !== 'string') {
    return false;
  }

  return /^([a-z][a-z\d+\-.]*:)?\/\//i.test(url);
}

;// ./node_modules/axios/lib/helpers/combineURLs.js


/**
 * Creates a new URL by combining the specified URLs
 *
 * @param {string} baseURL The base URL
 * @param {string} relativeURL The relative URL
 *
 * @returns {string} The combined URL
 */
function combineURLs(baseURL, relativeURL) {
  return relativeURL
    ? baseURL.replace(/\/?\/$/, '') + '/' + relativeURL.replace(/^\/+/, '')
    : baseURL;
}

;// ./node_modules/axios/lib/core/buildFullPath.js






const malformedHttpProtocol = /^https?:(?!\/\/)/i;
const httpProtocolControlCharacters = /[\t\n\r]/g;

function stripLeadingC0ControlOrSpace(url) {
  let i = 0;
  while (i < url.length && url.charCodeAt(i) <= 0x20) {
    i++;
  }
  return url.slice(i);
}

function normalizeURLForProtocolCheck(url) {
  return stripLeadingC0ControlOrSpace(url).replace(httpProtocolControlCharacters, '');
}

function assertValidHttpProtocolURL(url, config) {
  if (typeof url === 'string' && malformedHttpProtocol.test(normalizeURLForProtocolCheck(url))) {
    throw new core_AxiosError(
      'Invalid URL: missing "//" after protocol',
      core_AxiosError.ERR_INVALID_URL,
      config
    );
  }
}

/**
 * Creates a new URL by combining the baseURL with the requestedURL,
 * only when the requestedURL is not already an absolute URL.
 * If the requestURL is absolute, this function returns the requestedURL untouched.
 *
 * @param {string} baseURL The base URL
 * @param {string} requestedURL Absolute or relative URL to combine
 *
 * @returns {string} The combined full path
 */
function buildFullPath(baseURL, requestedURL, allowAbsoluteUrls, config) {
  assertValidHttpProtocolURL(requestedURL, config);
  let isRelativeUrl = !isAbsoluteURL(requestedURL);
  if (baseURL && (isRelativeUrl || allowAbsoluteUrls === false)) {
    assertValidHttpProtocolURL(baseURL, config);
    return combineURLs(baseURL, requestedURL);
  }
  return requestedURL;
}

;// ./node_modules/axios/lib/core/mergeConfig.js





const headersToObject = (thing) => (thing instanceof core_AxiosHeaders ? { ...thing } : thing);

/**
 * Config-specific merge-function which creates a new config-object
 * by merging two configuration objects together.
 *
 * @param {Object} config1
 * @param {Object} config2
 *
 * @returns {Object} New object resulting from merging config2 to config1
 */
function mergeConfig(config1, config2) {
  // eslint-disable-next-line no-param-reassign
  config1 = config1 || {};
  config2 = config2 || {};

  // Use a null-prototype object so that downstream reads such as `config.auth`
  // or `config.baseURL` cannot inherit polluted values from Object.prototype.
  // `hasOwnProperty` is restored as a non-enumerable own slot to preserve
  // ergonomics for user code that relies on it.
  const config = Object.create(null);
  Object.defineProperty(config, 'hasOwnProperty', {
    // Null-proto descriptor so a polluted Object.prototype.get cannot turn
    // this data descriptor into an accessor descriptor on the way in.
    __proto__: null,
    value: Object.prototype.hasOwnProperty,
    enumerable: false,
    writable: true,
    configurable: true,
  });

  function getMergedValue(target, source, prop, caseless) {
    if (utils.isPlainObject(target) && utils.isPlainObject(source)) {
      return utils.merge.call({ caseless }, target, source);
    } else if (utils.isPlainObject(source)) {
      return utils.merge({}, source);
    } else if (utils.isArray(source)) {
      return source.slice();
    }
    return source;
  }

  function mergeDeepProperties(a, b, prop, caseless) {
    if (!utils.isUndefined(b)) {
      return getMergedValue(a, b, prop, caseless);
    } else if (!utils.isUndefined(a)) {
      return getMergedValue(undefined, a, prop, caseless);
    }
  }

  // eslint-disable-next-line consistent-return
  function valueFromConfig2(a, b) {
    if (!utils.isUndefined(b)) {
      return getMergedValue(undefined, b);
    }
  }

  // eslint-disable-next-line consistent-return
  function defaultToConfig2(a, b) {
    if (!utils.isUndefined(b)) {
      return getMergedValue(undefined, b);
    } else if (!utils.isUndefined(a)) {
      return getMergedValue(undefined, a);
    }
  }

  function getMergedTransitionalOption(prop) {
    const transitional2 = utils.hasOwnProp(config2, 'transitional') ? config2.transitional : undefined;

    if (!utils.isUndefined(transitional2)) {
      if (utils.isPlainObject(transitional2)) {
        if (utils.hasOwnProp(transitional2, prop)) {
          return transitional2[prop];
        }
      } else {
        return undefined;
      }
    }

    const transitional1 = utils.hasOwnProp(config1, 'transitional') ? config1.transitional : undefined;

    if (utils.isPlainObject(transitional1) && utils.hasOwnProp(transitional1, prop)) {
      return transitional1[prop];
    }

    return undefined;
  }

  // eslint-disable-next-line consistent-return
  function mergeDirectKeys(a, b, prop) {
    if (utils.hasOwnProp(config2, prop)) {
      return getMergedValue(a, b);
    } else if (utils.hasOwnProp(config1, prop)) {
      return getMergedValue(undefined, a);
    }
  }

  const mergeMap = {
    url: valueFromConfig2,
    method: valueFromConfig2,
    data: valueFromConfig2,
    baseURL: defaultToConfig2,
    transformRequest: defaultToConfig2,
    transformResponse: defaultToConfig2,
    paramsSerializer: defaultToConfig2,
    timeout: defaultToConfig2,
    timeoutMessage: defaultToConfig2,
    withCredentials: defaultToConfig2,
    withXSRFToken: defaultToConfig2,
    adapter: defaultToConfig2,
    responseType: defaultToConfig2,
    xsrfCookieName: defaultToConfig2,
    xsrfHeaderName: defaultToConfig2,
    onUploadProgress: defaultToConfig2,
    onDownloadProgress: defaultToConfig2,
    decompress: defaultToConfig2,
    maxContentLength: defaultToConfig2,
    maxBodyLength: defaultToConfig2,
    beforeRedirect: defaultToConfig2,
    transport: defaultToConfig2,
    httpAgent: defaultToConfig2,
    httpsAgent: defaultToConfig2,
    cancelToken: defaultToConfig2,
    socketPath: defaultToConfig2,
    allowedSocketPaths: defaultToConfig2,
    responseEncoding: defaultToConfig2,
    validateStatus: mergeDirectKeys,
    headers: (a, b, prop) =>
      mergeDeepProperties(headersToObject(a), headersToObject(b), prop, true),
  };

  utils.forEach(Object.keys({ ...config1, ...config2 }), function computeConfigValue(prop) {
    if (prop === '__proto__' || prop === 'constructor' || prop === 'prototype') return;
    const merge = utils.hasOwnProp(mergeMap, prop) ? mergeMap[prop] : mergeDeepProperties;
    const a = utils.hasOwnProp(config1, prop) ? config1[prop] : undefined;
    const b = utils.hasOwnProp(config2, prop) ? config2[prop] : undefined;
    const configValue = merge(a, b, prop);
    (utils.isUndefined(configValue) && merge !== mergeDirectKeys) || (config[prop] = configValue);
  });

  if (
    utils.hasOwnProp(config2, 'validateStatus') &&
    utils.isUndefined(config2.validateStatus) &&
    getMergedTransitionalOption('validateStatusUndefinedResolves') === false
  ) {
    if (utils.hasOwnProp(config1, 'validateStatus')) {
      config.validateStatus = getMergedValue(undefined, config1.validateStatus);
    } else {
      delete config.validateStatus;
    }
  }

  return config;
}

;// ./node_modules/axios/lib/helpers/resolveConfig.js










const FORM_DATA_CONTENT_HEADERS = ['content-type', 'content-length'];

function setFormDataHeaders(headers, formHeaders, policy) {
  if (policy !== 'content-only') {
    headers.set(formHeaders);
    return;
  }

  Object.entries(formHeaders || {}).forEach(([key, val]) => {
    if (FORM_DATA_CONTENT_HEADERS.includes(key.toLowerCase())) {
      headers.set(key, val);
    }
  });
}

/**
 * Encode a UTF-8 string to a Latin-1 byte string for use with btoa().
 * This is a modern replacement for the deprecated unescape(encodeURIComponent(str)) pattern.
 *
 * @param {string} str The string to encode
 *
 * @returns {string} UTF-8 bytes as a Latin-1 string
 */
const encodeUTF8 = (str) =>
  encodeURIComponent(str).replace(/%([0-9A-F]{2})/gi, (_, hex) =>
    String.fromCharCode(parseInt(hex, 16))
  );

function resolveConfig(config) {
  const newConfig = mergeConfig({}, config);

  // Read only own properties to prevent prototype pollution gadgets
  // (e.g. Object.prototype.baseURL = 'https://evil.com').
  const own = (key) => (utils.hasOwnProp(newConfig, key) ? newConfig[key] : undefined);

  const data = own('data');
  let withXSRFToken = own('withXSRFToken');
  const xsrfHeaderName = own('xsrfHeaderName');
  const xsrfCookieName = own('xsrfCookieName');
  let headers = own('headers');
  const auth = own('auth');
  const baseURL = own('baseURL');
  const allowAbsoluteUrls = own('allowAbsoluteUrls');
  const url = own('url');

  newConfig.headers = headers = core_AxiosHeaders.from(headers);

  newConfig.url = buildURL(
    buildFullPath(baseURL, url, allowAbsoluteUrls, newConfig),
    own('params'),
    own('paramsSerializer')
  );

  // HTTP basic authentication
  if (auth) {
    const username = utils.getSafeProp(auth, 'username') || '';
    const password = utils.getSafeProp(auth, 'password') || '';

    try {
      headers.set(
        'Authorization',
        'Basic ' + btoa(username + ':' + (password ? encodeUTF8(password) : ''))
      );
    } catch (e) {
      throw core_AxiosError.from(e, core_AxiosError.ERR_BAD_OPTION_VALUE, config);
    }
  }

  if (utils.isFormData(data)) {
    if (
      platform.hasStandardBrowserEnv ||
      platform.hasStandardBrowserWebWorkerEnv ||
      utils.isReactNative(data)
    ) {
      headers.setContentType(undefined); // browser/web worker/RN handles it
    } else if (utils.isFunction(data.getHeaders)) {
      // Node.js FormData (like form-data package)
      setFormDataHeaders(headers, data.getHeaders(), own('formDataHeaderPolicy'));
    }
  }

  // Add xsrf header
  // This is only done if running in a standard browser environment.
  // Specifically not if we're in a web worker, or react-native.

  if (platform.hasStandardBrowserEnv) {
    if (utils.isFunction(withXSRFToken)) {
      withXSRFToken = withXSRFToken(newConfig);
    }

    // Strict boolean check — prevents proto-pollution gadgets (e.g. Object.prototype.withXSRFToken = 1)
    // and misconfigurations (e.g. "false") from short-circuiting the same-origin check and leaking
    // the XSRF token cross-origin.
    const shouldSendXSRF =
      withXSRFToken === true || (withXSRFToken == null && isURLSameOrigin(newConfig.url));

    if (shouldSendXSRF) {
      const xsrfValue = xsrfHeaderName && xsrfCookieName && cookies.read(xsrfCookieName);

      if (xsrfValue) {
        headers.set(xsrfHeaderName, xsrfValue);
      }
    }
  }

  return newConfig;
}

/* harmony default export */ const helpers_resolveConfig = (resolveConfig);

;// ./node_modules/axios/lib/adapters/xhr.js












const isXHRAdapterSupported = typeof XMLHttpRequest !== 'undefined';

/* harmony default export */ const xhr = (isXHRAdapterSupported &&
  function (config) {
    return new Promise(function dispatchXhrRequest(resolve, reject) {
      const _config = helpers_resolveConfig(config);
      let requestData = _config.data;
      const requestHeaders = core_AxiosHeaders.from(_config.headers).normalize();
      let { responseType, onUploadProgress, onDownloadProgress } = _config;
      let onCanceled;
      let uploadThrottled, downloadThrottled;
      let flushUpload, flushDownload;

      function done() {
        flushUpload && flushUpload(); // flush events
        flushDownload && flushDownload(); // flush events

        _config.cancelToken && _config.cancelToken.unsubscribe(onCanceled);

        _config.signal && _config.signal.removeEventListener('abort', onCanceled);
      }

      let request = new XMLHttpRequest();

      request.open(_config.method.toUpperCase(), _config.url, true);

      // Set the request timeout in MS
      request.timeout = _config.timeout;

      function onloadend() {
        if (!request) {
          return;
        }
        // Prepare the response
        const responseHeaders = core_AxiosHeaders.from(
          'getAllResponseHeaders' in request && request.getAllResponseHeaders()
        );
        const responseData =
          !responseType || responseType === 'text' || responseType === 'json'
            ? request.responseText
            : request.response;
        const response = {
          data: responseData,
          status: request.status,
          statusText: request.statusText,
          headers: responseHeaders,
          config,
          request,
        };

        settle(
          function _resolve(value) {
            resolve(value);
            done();
          },
          function _reject(err) {
            reject(err);
            done();
          },
          response
        );

        // Clean up request
        request = null;
      }

      if ('onloadend' in request) {
        // Use onloadend if available
        request.onloadend = onloadend;
      } else {
        // Listen for ready state to emulate onloadend
        request.onreadystatechange = function handleLoad() {
          if (!request || request.readyState !== 4) {
            return;
          }

          // The request errored out and we didn't get a response, this will be
          // handled by onerror instead
          // With one exception: request that using file: protocol, most browsers
          // will return status as 0 even though it's a successful request
          if (
            request.status === 0 &&
            !(request.responseURL && request.responseURL.startsWith('file:'))
          ) {
            return;
          }
          // readystate handler is calling before onerror or ontimeout handlers,
          // so we should call onloadend on the next 'tick'
          setTimeout(onloadend);
        };
      }

      // Handle browser request cancellation (as opposed to a manual cancellation)
      request.onabort = function handleAbort() {
        if (!request) {
          return;
        }

        reject(new core_AxiosError('Request aborted', core_AxiosError.ECONNABORTED, config, request));
        done();

        // Clean up request
        request = null;
      };

      // Handle low level network errors
      request.onerror = function handleError(event) {
        // Browsers deliver a ProgressEvent in XHR onerror
        // (message may be empty; when present, surface it)
        // See https://developer.mozilla.org/docs/Web/API/XMLHttpRequest/error_event
        const msg = event && event.message ? event.message : 'Network Error';
        const err = new core_AxiosError(msg, core_AxiosError.ERR_NETWORK, config, request);
        // attach the underlying event for consumers who want details
        err.event = event || null;
        reject(err);
        done();
        request = null;
      };

      // Handle timeout
      request.ontimeout = function handleTimeout() {
        let timeoutErrorMessage = _config.timeout
          ? 'timeout of ' + _config.timeout + 'ms exceeded'
          : 'timeout exceeded';
        const transitional = _config.transitional || defaults_transitional;
        if (_config.timeoutErrorMessage) {
          timeoutErrorMessage = _config.timeoutErrorMessage;
        }
        reject(
          new core_AxiosError(
            timeoutErrorMessage,
            transitional.clarifyTimeoutError ? core_AxiosError.ETIMEDOUT : core_AxiosError.ECONNABORTED,
            config,
            request
          )
        );
        done();

        // Clean up request
        request = null;
      };

      // Remove Content-Type if data is undefined
      requestData === undefined && requestHeaders.setContentType(null);

      // Add headers to the request
      if ('setRequestHeader' in request) {
        utils.forEach(toByteStringHeaderObject(requestHeaders), function setRequestHeader(val, key) {
          request.setRequestHeader(key, val);
        });
      }

      // Add withCredentials to request if needed
      if (!utils.isUndefined(_config.withCredentials)) {
        request.withCredentials = !!_config.withCredentials;
      }

      // Add responseType to request if needed
      if (responseType && responseType !== 'json') {
        request.responseType = _config.responseType;
      }

      // Handle progress if needed
      if (onDownloadProgress) {
        [downloadThrottled, flushDownload] = progressEventReducer(onDownloadProgress, true);
        request.addEventListener('progress', downloadThrottled);
      }

      // Not all browsers support upload events
      if (onUploadProgress && request.upload) {
        [uploadThrottled, flushUpload] = progressEventReducer(onUploadProgress);

        request.upload.addEventListener('progress', uploadThrottled);

        request.upload.addEventListener('loadend', flushUpload);
      }

      if (_config.cancelToken || _config.signal) {
        // Handle cancellation
        // eslint-disable-next-line func-names
        onCanceled = (cancel) => {
          if (!request) {
            return;
          }
          reject(!cancel || cancel.type ? new cancel_CanceledError(null, config, request) : cancel);
          request.abort();
          done();
          request = null;
        };

        _config.cancelToken && _config.cancelToken.subscribe(onCanceled);
        if (_config.signal) {
          _config.signal.aborted
            ? onCanceled()
            : _config.signal.addEventListener('abort', onCanceled);
        }
      }

      const protocol = parseProtocol(_config.url);

      if (protocol && !platform.protocols.includes(protocol)) {
        reject(
          new core_AxiosError(
            'Unsupported protocol ' + protocol + ':',
            core_AxiosError.ERR_BAD_REQUEST,
            config
          )
        );
        done();
        return;
      }

      // Send the request
      request.send(requestData || null);
    });
  });

;// ./node_modules/axios/lib/helpers/composeSignals.js




const composeSignals = (signals, timeout) => {
  signals = signals ? signals.filter(Boolean) : [];

  if (!timeout && !signals.length) {
    return;
  }

  const controller = new AbortController();

  let aborted = false;

  const onabort = function (reason) {
    if (!aborted) {
      aborted = true;
      unsubscribe();
      const err = reason instanceof Error ? reason : this.reason;
      controller.abort(
        err instanceof core_AxiosError
          ? err
          : new cancel_CanceledError(err instanceof Error ? err.message : err)
      );
    }
  };

  let timer =
    timeout &&
    setTimeout(() => {
      timer = null;
      onabort(new core_AxiosError(`timeout of ${timeout}ms exceeded`, core_AxiosError.ETIMEDOUT));
    }, timeout);

  const unsubscribe = () => {
    if (!signals) { return; }
    timer && clearTimeout(timer);
    timer = null;
    signals.forEach((signal) => {
      signal.unsubscribe
        ? signal.unsubscribe(onabort)
        : signal.removeEventListener('abort', onabort);
    });
    signals = null;
  };

  signals.forEach((signal) => signal.addEventListener('abort', onabort, { once: true }));

  const { signal } = controller;

  signal.unsubscribe = () => utils.asap(unsubscribe);

  return signal;
};

/* harmony default export */ const helpers_composeSignals = (composeSignals);

;// ./node_modules/axios/lib/helpers/trackStream.js
const streamChunk = function* (chunk, chunkSize) {
  let len = chunk.byteLength;

  if (!chunkSize || len < chunkSize) {
    yield chunk;
    return;
  }

  let pos = 0;
  let end;

  while (pos < len) {
    end = pos + chunkSize;
    yield chunk.slice(pos, end);
    pos = end;
  }
};

const readBytes = async function* (iterable, chunkSize) {
  for await (const chunk of readStream(iterable)) {
    yield* streamChunk(chunk, chunkSize);
  }
};

const readStream = async function* (stream) {
  if (stream[Symbol.asyncIterator]) {
    yield* stream;
    return;
  }

  const reader = stream.getReader();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      yield value;
    }
  } finally {
    await reader.cancel();
  }
};

const trackStream = (stream, chunkSize, onProgress, onFinish) => {
  const iterator = readBytes(stream, chunkSize);

  let bytes = 0;
  let done;
  let _onFinish = (e) => {
    if (!done) {
      done = true;
      onFinish && onFinish(e);
    }
  };

  return new ReadableStream(
    {
      async pull(controller) {
        try {
          const { done, value } = await iterator.next();

          if (done) {
            _onFinish();
            controller.close();
            return;
          }

          let len = value.byteLength;
          if (onProgress) {
            let loadedBytes = (bytes += len);
            onProgress(loadedBytes);
          }
          controller.enqueue(new Uint8Array(value));
        } catch (err) {
          _onFinish(err);
          throw err;
        }
      },
      cancel(reason) {
        _onFinish(reason);
        return iterator.return();
      },
    },
    {
      highWaterMark: 2,
    }
  );
};

;// ./node_modules/axios/lib/helpers/estimateDataURLDecodedBytes.js
/**
 * Estimate decoded byte length of a data:// URL *without* allocating large buffers.
 * - For base64: compute exact decoded size using length and padding;
 *               handle %XX at the character-count level (no string allocation).
 * - For non-base64: compute the exact percent-decoded UTF-8 byte length.
 *
 * @param {string} url
 * @returns {number}
 */
const isHexDigit = (charCode) =>
  (charCode >= 48 && charCode <= 57) ||
  (charCode >= 65 && charCode <= 70) ||
  (charCode >= 97 && charCode <= 102);

const isPercentEncodedByte = (str, i, len) =>
  i + 2 < len && isHexDigit(str.charCodeAt(i + 1)) && isHexDigit(str.charCodeAt(i + 2));

function estimateDataURLDecodedBytes(url) {
  if (!url || typeof url !== 'string') return 0;
  if (!url.startsWith('data:')) return 0;

  const comma = url.indexOf(',');
  if (comma < 0) return 0;

  const meta = url.slice(5, comma);
  const body = url.slice(comma + 1);
  const isBase64 = /;base64/i.test(meta);

  if (isBase64) {
    let effectiveLen = body.length;
    const len = body.length; // cache length

    for (let i = 0; i < len; i++) {
      if (body.charCodeAt(i) === 37 /* '%' */ && i + 2 < len) {
        const a = body.charCodeAt(i + 1);
        const b = body.charCodeAt(i + 2);
        const isHex = isHexDigit(a) && isHexDigit(b);

        if (isHex) {
          effectiveLen -= 2;
          i += 2;
        }
      }
    }

    let pad = 0;
    let idx = len - 1;

    const tailIsPct3D = (j) =>
      j >= 2 &&
      body.charCodeAt(j - 2) === 37 && // '%'
      body.charCodeAt(j - 1) === 51 && // '3'
      (body.charCodeAt(j) === 68 || body.charCodeAt(j) === 100); // 'D' or 'd'

    if (idx >= 0) {
      if (body.charCodeAt(idx) === 61 /* '=' */) {
        pad++;
        idx--;
      } else if (tailIsPct3D(idx)) {
        pad++;
        idx -= 3;
      }
    }

    if (pad === 1 && idx >= 0) {
      if (body.charCodeAt(idx) === 61 /* '=' */) {
        pad++;
      } else if (tailIsPct3D(idx)) {
        pad++;
      }
    }

    const groups = Math.floor(effectiveLen / 4);
    const bytes = groups * 3 - (pad || 0);
    return bytes > 0 ? bytes : 0;
  }

  // Compute UTF-8 byte length directly from UTF-16 code units without allocating
  // a byte buffer (TextEncoder.encode would defeat the DoS guard on large bodies).
  // Valid %XX triplets count as one decoded byte; this matches the bytes that
  // decodeURIComponent(body) would produce before Buffer re-encodes the string.
  let bytes = 0;
  for (let i = 0, len = body.length; i < len; i++) {
    const c = body.charCodeAt(i);
    if (c === 37 /* '%' */ && isPercentEncodedByte(body, i, len)) {
      bytes += 1;
      i += 2;
    } else if (c < 0x80) {
      bytes += 1;
    } else if (c < 0x800) {
      bytes += 2;
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < len) {
      const next = body.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i++;
      } else {
        bytes += 3;
      }
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

;// ./node_modules/axios/lib/adapters/fetch.js













const DEFAULT_CHUNK_SIZE = 64 * 1024;

const { isFunction: fetch_isFunction } = utils;

/**
 * Encode a UTF-8 string to a Latin-1 byte string for use with btoa().
 * This is a modern replacement for the deprecated unescape(encodeURIComponent(str)) pattern.
 *
 * @param {string} str The string to encode
 *
 * @returns {string} UTF-8 bytes as a Latin-1 string
 */
const fetch_encodeUTF8 = (str) =>
  encodeURIComponent(str).replace(/%([0-9A-F]{2})/gi, (_, hex) =>
    String.fromCharCode(parseInt(hex, 16))
  );

// Node's WHATWG URL parser returns `username` and `password` percent-encoded.
// Decode before composing the `auth` option so credentials such as
// `my%40email.com:pass` are sent as `my@email.com:pass`. Falls back to the
// original value for malformed input so a bad encoding never throws.
const decodeURIComponentSafe = (value) => {
  if (!utils.isString(value)) {
    return value;
  }

  try {
    return decodeURIComponent(value);
  } catch (error) {
    return value;
  }
};

const test = (fn, ...args) => {
  try {
    return !!fn(...args);
  } catch (e) {
    return false;
  }
};

const maybeWithAuthCredentials = (url) => {
  const protocolIndex = url.indexOf('://');
  let urlToCheck = url;
  if (protocolIndex !== -1) {
    urlToCheck = urlToCheck.slice(protocolIndex + 3);
  }
  return urlToCheck.includes('@') || urlToCheck.includes(':');
};

const factory = (env) => {
  const globalObject =
    utils.global !== undefined && utils.global !== null
      ? utils.global
      : globalThis;
  const { ReadableStream, TextEncoder } = globalObject;

  env = utils.merge.call(
    {
      skipUndefined: true,
    },
    {
      Request: globalObject.Request,
      Response: globalObject.Response,
    },
    env
  );

  const { fetch: envFetch, Request, Response } = env;
  const isFetchSupported = envFetch ? fetch_isFunction(envFetch) : typeof fetch === 'function';
  const isRequestSupported = fetch_isFunction(Request);
  const isResponseSupported = fetch_isFunction(Response);

  if (!isFetchSupported) {
    return false;
  }

  const isReadableStreamSupported = isFetchSupported && fetch_isFunction(ReadableStream);

  const encodeText =
    isFetchSupported &&
    (typeof TextEncoder === 'function'
      ? (
          (encoder) => (str) =>
            encoder.encode(str)
        )(new TextEncoder())
      : async (str) => new Uint8Array(await new Request(str).arrayBuffer()));

  const supportsRequestStream =
    isRequestSupported &&
    isReadableStreamSupported &&
    test(() => {
      let duplexAccessed = false;

      const request = new Request(platform.origin, {
        body: new ReadableStream(),
        method: 'POST',
        get duplex() {
          duplexAccessed = true;
          return 'half';
        },
      });

      const hasContentType = request.headers.has('Content-Type');

      if (request.body != null) {
        request.body.cancel();
      }

      return duplexAccessed && !hasContentType;
    });

  const supportsResponseStream =
    isResponseSupported &&
    isReadableStreamSupported &&
    test(() => utils.isReadableStream(new Response('').body));

  const resolvers = {
    stream: supportsResponseStream && ((res) => res.body),
  };

  isFetchSupported &&
    (() => {
      ['text', 'arrayBuffer', 'blob', 'formData', 'stream'].forEach((type) => {
        !resolvers[type] &&
          (resolvers[type] = (res, config) => {
            let method = res && res[type];

            if (method) {
              return method.call(res);
            }

            throw new core_AxiosError(
              `Response type '${type}' is not supported`,
              core_AxiosError.ERR_NOT_SUPPORT,
              config
            );
          });
      });
    })();

  const getBodyLength = async (body) => {
    if (body == null) {
      return 0;
    }

    if (utils.isBlob(body)) {
      return body.size;
    }

    if (utils.isSpecCompliantForm(body)) {
      const _request = new Request(platform.origin, {
        method: 'POST',
        body,
      });
      return (await _request.arrayBuffer()).byteLength;
    }

    if (utils.isArrayBufferView(body) || utils.isArrayBuffer(body)) {
      return body.byteLength;
    }

    if (utils.isURLSearchParams(body)) {
      body = body + '';
    }

    if (utils.isString(body)) {
      return (await encodeText(body)).byteLength;
    }
  };

  const resolveBodyLength = async (headers, body) => {
    const length = utils.toFiniteNumber(headers.getContentLength());

    return length == null ? getBodyLength(body) : length;
  };

  return async (config) => {
    let {
      url,
      method,
      data,
      signal,
      cancelToken,
      timeout,
      onDownloadProgress,
      onUploadProgress,
      responseType,
      headers,
      withCredentials = 'same-origin',
      fetchOptions,
      maxContentLength,
      maxBodyLength,
    } = helpers_resolveConfig(config);

    const hasMaxContentLength = utils.isNumber(maxContentLength) && maxContentLength > -1;
    const hasMaxBodyLength = utils.isNumber(maxBodyLength) && maxBodyLength > -1;
    const own = (key) => (utils.hasOwnProp(config, key) ? config[key] : undefined);

    let _fetch = envFetch || fetch;

    responseType = responseType ? (responseType + '').toLowerCase() : 'text';

    let composedSignal = helpers_composeSignals(
      [signal, cancelToken && cancelToken.toAbortSignal()],
      timeout
    );

    let request = null;

    const unsubscribe =
      composedSignal &&
      composedSignal.unsubscribe &&
      (() => {
        composedSignal.unsubscribe();
      });

    let requestContentLength;

    // AxiosError we raise while the request body is being streamed. Captured
    // by identity so the catch block can surface it directly, regardless of
    // how the runtime wraps the resulting fetch rejection (undici exposes it
    // as `err.cause`; some browsers drop the original error entirely).
    let pendingBodyError = null;

    const maxBodyLengthError = () =>
      new core_AxiosError(
        'Request body larger than maxBodyLength limit',
        core_AxiosError.ERR_BAD_REQUEST,
        config,
        request
      );

    try {
      // HTTP basic authentication
      let auth = undefined;
      const configAuth = own('auth');

      if (configAuth) {
        const username = utils.getSafeProp(configAuth, 'username') || '';
        const password = utils.getSafeProp(configAuth, 'password') || '';
        auth = {
          username,
          password
        };
      }

      if (maybeWithAuthCredentials(url)) {
        const parsedURL = new URL(url, platform.origin);

        if (!auth && (parsedURL.username || parsedURL.password)) {
          const urlUsername = decodeURIComponentSafe(parsedURL.username);
          const urlPassword = decodeURIComponentSafe(parsedURL.password);
          auth = {
            username: urlUsername,
            password: urlPassword
          };
        }

        if (parsedURL.username || parsedURL.password) {
          parsedURL.username = '';
          parsedURL.password = '';
          url = parsedURL.href;
        }
      }

      if (auth) {
        headers.delete('authorization');
        headers.set(
          'Authorization',
          'Basic ' + btoa(fetch_encodeUTF8((auth.username || '') + ':' + (auth.password || '')))
        );
      }

      // Enforce maxContentLength for data: URLs up-front so we never materialize
      // an oversized payload. The HTTP adapter applies the same check (see http.js
      // "if (protocol === 'data:')" branch).
      if (hasMaxContentLength && typeof url === 'string' && url.startsWith('data:')) {
        const estimated = estimateDataURLDecodedBytes(url);
        if (estimated > maxContentLength) {
          throw new core_AxiosError(
            'maxContentLength size of ' + maxContentLength + ' exceeded',
            core_AxiosError.ERR_BAD_RESPONSE,
            config,
            request
          );
        }
      }

      // Enforce maxBodyLength against known-size bodies before dispatch using
      // the body's *actual* size — never a caller-declared Content-Length,
      // which could under-report to slip an oversized body past the check.
      // Unknown-size streams return undefined here and are counted per-chunk
      // below as fetch consumes them.
      if (hasMaxBodyLength && method !== 'get' && method !== 'head') {
        const outboundLength = await getBodyLength(data);
        if (typeof outboundLength === 'number' && isFinite(outboundLength)) {
          requestContentLength = outboundLength;
          if (outboundLength > maxBodyLength) {
            throw maxBodyLengthError();
          }
        }
      }

      // A streamed body under maxBodyLength must be counted as fetch consumes
      // it; its size is never trusted from a caller-declared Content-Length.
      const mustEnforceStreamBody =
        hasMaxBodyLength && (utils.isReadableStream(data) || utils.isStream(data));

      const trackRequestStream = (stream, onProgress, flush) =>
        trackStream(
          stream,
          DEFAULT_CHUNK_SIZE,
          (loadedBytes) => {
            if (hasMaxBodyLength && loadedBytes > maxBodyLength) {
              throw (pendingBodyError = maxBodyLengthError());
            }
            onProgress && onProgress(loadedBytes);
          },
          flush
        );

      if (
        supportsRequestStream &&
        method !== 'get' &&
        method !== 'head' &&
        (onUploadProgress || mustEnforceStreamBody)
      ) {
        requestContentLength =
          requestContentLength == null ? await resolveBodyLength(headers, data) : requestContentLength;

        // A declared length of 0 is only trusted to skip the wrap when we are
        // not enforcing a stream limit (which must not rely on that header).
        if (requestContentLength !== 0 || mustEnforceStreamBody) {
          let _request = new Request(url, {
            method: 'POST',
            body: data,
            duplex: 'half',
          });

          let contentTypeHeader;

          if (utils.isFormData(data) && (contentTypeHeader = _request.headers.get('content-type'))) {
            headers.setContentType(contentTypeHeader);
          }

          if (_request.body) {
            const [onProgress, flush] =
              (onUploadProgress &&
                progressEventDecorator(
                  requestContentLength,
                  progressEventReducer(asyncDecorator(onUploadProgress))
                )) ||
              [];

            data = trackRequestStream(_request.body, onProgress, flush);
          }
        }
      } else if (
        mustEnforceStreamBody &&
        !isRequestSupported &&
        isReadableStreamSupported &&
        method !== 'get' &&
        method !== 'head'
      ) {
        data = trackRequestStream(data);
      } else if (
        mustEnforceStreamBody &&
        isRequestSupported &&
        !supportsRequestStream &&
        method !== 'get' &&
        method !== 'head'
      ) {
        throw new core_AxiosError(
          'Stream request bodies are not supported by the current fetch implementation',
          core_AxiosError.ERR_NOT_SUPPORT,
          config,
          request
        );
      }

      if (!utils.isString(withCredentials)) {
        withCredentials = withCredentials ? 'include' : 'omit';
      }

      // Cloudflare Workers throws when credentials are defined
      // see https://github.com/cloudflare/workerd/issues/902
      const isCredentialsSupported = isRequestSupported && 'credentials' in Request.prototype;

      // If data is FormData and Content-Type is multipart/form-data without boundary,
      // delete it so fetch can set it correctly with the boundary
      if (utils.isFormData(data)) {
        const contentType = headers.getContentType();
        if (
          contentType &&
          /^multipart\/form-data/i.test(contentType) &&
          !/boundary=/i.test(contentType)
        ) {
          headers.delete('content-type');
        }
      }

      // Set User-Agent header if not already set (fetch defaults to 'node' in Node.js)
      headers.set('User-Agent', 'axios/' + (/* inlined export .VERSION */"1.18.1"), false);

      const resolvedOptions = {
        ...fetchOptions,
        signal: composedSignal,
        method: method.toUpperCase(),
        headers: toByteStringHeaderObject(headers.normalize()),
        body: data,
        duplex: 'half',
        credentials: isCredentialsSupported ? withCredentials : undefined,
      };

      request = isRequestSupported && new Request(url, resolvedOptions);

      let response = await (isRequestSupported
        ? _fetch(request, fetchOptions)
        : _fetch(url, resolvedOptions));

      const responseHeaders = core_AxiosHeaders.from(response.headers);

      // Cheap pre-check: if the server honestly declares a content-length that
      // already exceeds the cap, reject before we start streaming.
      if (hasMaxContentLength) {
        const declaredLength = utils.toFiniteNumber(responseHeaders.getContentLength());
        if (declaredLength != null && declaredLength > maxContentLength) {
          throw new core_AxiosError(
            'maxContentLength size of ' + maxContentLength + ' exceeded',
            core_AxiosError.ERR_BAD_RESPONSE,
            config,
            request
          );
        }
      }

      const isStreamResponse =
        supportsResponseStream && (responseType === 'stream' || responseType === 'response');

      if (
        supportsResponseStream &&
        response.body &&
        (onDownloadProgress || hasMaxContentLength || (isStreamResponse && unsubscribe))
      ) {
        const options = {};

        ['status', 'statusText', 'headers'].forEach((prop) => {
          options[prop] = response[prop];
        });

        const responseContentLength = utils.toFiniteNumber(responseHeaders.getContentLength());

        const [onProgress, flush] =
          (onDownloadProgress &&
            progressEventDecorator(
              responseContentLength,
              progressEventReducer(asyncDecorator(onDownloadProgress), true)
            )) ||
          [];

        let bytesRead = 0;
        const onChunkProgress = (loadedBytes) => {
          if (hasMaxContentLength) {
            bytesRead = loadedBytes;
            if (bytesRead > maxContentLength) {
              throw new core_AxiosError(
                'maxContentLength size of ' + maxContentLength + ' exceeded',
                core_AxiosError.ERR_BAD_RESPONSE,
                config,
                request
              );
            }
          }
          onProgress && onProgress(loadedBytes);
        };

        response = new Response(
          trackStream(response.body, DEFAULT_CHUNK_SIZE, onChunkProgress, () => {
            flush && flush();
            unsubscribe && unsubscribe();
          }),
          options
        );
      }

      responseType = responseType || 'text';

      let responseData = await resolvers[utils.findKey(resolvers, responseType) || 'text'](
        response,
        config
      );

      // Fallback enforcement for environments without ReadableStream support
      // (legacy runtimes). Detect materialized size from typed output; skip
      // streams/Response passthrough since the user will read those themselves.
      if (hasMaxContentLength && !supportsResponseStream && !isStreamResponse) {
        let materializedSize;
        if (responseData != null) {
          if (typeof responseData.byteLength === 'number') {
            materializedSize = responseData.byteLength;
          } else if (typeof responseData.size === 'number') {
            materializedSize = responseData.size;
          } else if (typeof responseData === 'string') {
            materializedSize =
              typeof TextEncoder === 'function'
                ? new TextEncoder().encode(responseData).byteLength
                : responseData.length;
          }
        }
        if (typeof materializedSize === 'number' && materializedSize > maxContentLength) {
          throw new core_AxiosError(
            'maxContentLength size of ' + maxContentLength + ' exceeded',
            core_AxiosError.ERR_BAD_RESPONSE,
            config,
            request
          );
        }
      }

      !isStreamResponse && unsubscribe && unsubscribe();

      return await new Promise((resolve, reject) => {
        settle(resolve, reject, {
          data: responseData,
          headers: core_AxiosHeaders.from(response.headers),
          status: response.status,
          statusText: response.statusText,
          config,
          request,
        });
      });
    } catch (err) {
      unsubscribe && unsubscribe();

      // Safari can surface fetch aborts as a DOMException-like object whose
      // branded getters throw. Prefer our composed signal reason before reading
      // the caught error, preserving timeout vs cancellation semantics.
      if (composedSignal && composedSignal.aborted && composedSignal.reason instanceof core_AxiosError) {
        const canceledError = composedSignal.reason;
        canceledError.config = config;
        request && (canceledError.request = request);
        if (err !== canceledError) {
          // Non-enumerable to match native Error `cause` semantics so loggers
          // don't recurse into circular fetch internals (see #7205).
          Object.defineProperty(canceledError, 'cause', {
            __proto__: null,
            value: err,
            writable: true,
            enumerable: false,
            configurable: true,
          });
        }
        throw canceledError;
      }

      // Surface a maxBodyLength violation we raised while the request body was
      // being streamed. Matching by identity (rather than reading
      // `err.cause.isAxiosError`) keeps the error deterministic across runtimes
      // and avoids both prototype-pollution reads and mis-attributing a foreign
      // AxiosError that merely happened to land in `err.cause`.
      if (pendingBodyError) {
        request && !pendingBodyError.request && (pendingBodyError.request = request);
        throw pendingBodyError;
      }

      // Re-throw AxiosErrors we raised synchronously (data: URL / content-length
      // pre-checks, response size enforcement) without re-wrapping them.
      if (err instanceof core_AxiosError) {
        request && !err.request && (err.request = request);
        throw err;
      }

      if (err && err.name === 'TypeError' && /Load failed|fetch/i.test(err.message)) {
        const networkError = new core_AxiosError(
          'Network Error',
          core_AxiosError.ERR_NETWORK,
          config,
          request,
          err && err.response
        );
        // Non-enumerable to match native Error `cause` semantics so loggers
        // don't recurse into circular fetch internals (see #7205).
        Object.defineProperty(networkError, 'cause', {
          __proto__: null,
          value: err.cause || err,
          writable: true,
          enumerable: false,
          configurable: true,
        });
        throw networkError;
      }

      throw core_AxiosError.from(err, err && err.code, config, request, err && err.response);
    }
  };
};

const seedCache = new Map();

const getFetch = (config) => {
  let env = (config && config.env) || {};
  const { fetch, Request, Response } = env;
  const seeds = [Request, Response, fetch];

  let len = seeds.length,
    i = len,
    seed,
    target,
    map = seedCache;

  while (i--) {
    seed = seeds[i];
    target = map.get(seed);

    target === undefined && map.set(seed, (target = i ? new Map() : factory(env)));

    map = target;
  }

  return target;
};

const adapter = getFetch();

/* harmony default export */ const adapters_fetch = ((/* unused pure expression or super */ null && (adapter)));

;// ./node_modules/axios/lib/adapters/adapters.js






/**
 * Known adapters mapping.
 * Provides environment-specific adapters for Axios:
 * - `http` for Node.js
 * - `xhr` for browsers
 * - `fetch` for fetch API-based requests
 *
 * @type {Object<string, Function|Object>}
 */
const knownAdapters = {
  http: (/* inlined export ["default"] */null),
  xhr: xhr,
  fetch: {
    get: getFetch,
  },
};

// Assign adapter names for easier debugging and identification
utils.forEach(knownAdapters, (fn, value) => {
  if (fn) {
    try {
      // Null-proto descriptors so a polluted Object.prototype.get cannot turn
      // these data descriptors into accessor descriptors on the way in.
      Object.defineProperty(fn, 'name', { __proto__: null, value });
    } catch (e) {
      // eslint-disable-next-line no-empty
    }
    Object.defineProperty(fn, 'adapterName', { __proto__: null, value });
  }
});

/**
 * Render a rejection reason string for unknown or unsupported adapters
 *
 * @param {string} reason
 * @returns {string}
 */
const renderReason = (reason) => `- ${reason}`;

/**
 * Check if the adapter is resolved (function, null, or false)
 *
 * @param {Function|null|false} adapter
 * @returns {boolean}
 */
const isResolvedHandle = (adapter) =>
  utils.isFunction(adapter) || adapter === null || adapter === false;

/**
 * Get the first suitable adapter from the provided list.
 * Tries each adapter in order until a supported one is found.
 * Throws an AxiosError if no adapter is suitable.
 *
 * @param {Array<string|Function>|string|Function} adapters - Adapter(s) by name or function.
 * @param {Object} config - Axios request configuration
 * @throws {AxiosError} If no suitable adapter is available
 * @returns {Function} The resolved adapter function
 */
function getAdapter(adapters, config) {
  adapters = utils.isArray(adapters) ? adapters : [adapters];

  const { length } = adapters;
  let nameOrAdapter;
  let adapter;

  const rejectedReasons = {};

  for (let i = 0; i < length; i++) {
    nameOrAdapter = adapters[i];
    let id;

    adapter = nameOrAdapter;

    if (!isResolvedHandle(nameOrAdapter)) {
      adapter = knownAdapters[(id = String(nameOrAdapter)).toLowerCase()];

      if (adapter === undefined) {
        throw new core_AxiosError(`Unknown adapter '${id}'`);
      }
    }

    if (adapter && (utils.isFunction(adapter) || (adapter = adapter.get(config)))) {
      break;
    }

    rejectedReasons[id || '#' + i] = adapter;
  }

  if (!adapter) {
    const reasons = Object.entries(rejectedReasons).map(
      ([id, state]) =>
        `adapter ${id} ` +
        (state === false ? 'is not supported by the environment' : 'is not available in the build')
    );

    let s = length
      ? reasons.length > 1
        ? 'since :\n' + reasons.map(renderReason).join('\n')
        : ' ' + renderReason(reasons[0])
      : 'as no adapter specified';

    throw new core_AxiosError(
      `There is no suitable adapter to dispatch the request ` + s,
      core_AxiosError.ERR_NOT_SUPPORT
    );
  }

  return adapter;
}

/**
 * Exports Axios adapters and utility to resolve an adapter
 */
/* harmony default export */ const adapters = ({
  /**
   * Resolve an adapter from a list of adapter names or functions.
   * @type {Function}
   */
  getAdapter,

  /**
   * Exposes all known adapters
   * @type {Object<string, Function|Object>}
   */
  adapters: knownAdapters,
});

;// ./node_modules/axios/lib/core/dispatchRequest.js









/**
 * Throws a `CanceledError` if cancellation has been requested.
 *
 * @param {Object} config The config that is to be used for the request
 *
 * @returns {void}
 */
function throwIfCancellationRequested(config) {
  if (config.cancelToken) {
    config.cancelToken.throwIfRequested();
  }

  if (config.signal && config.signal.aborted) {
    throw new cancel_CanceledError(null, config);
  }
}

/**
 * Dispatch a request to the server using the configured adapter.
 *
 * @param {object} config The config that is to be used for the request
 *
 * @returns {Promise} The Promise to be fulfilled
 */
function dispatchRequest(config) {
  throwIfCancellationRequested(config);

  config.headers = core_AxiosHeaders.from(config.headers);

  // Transform request data
  config.data = transformData.call(config, config.transformRequest);

  if (['post', 'put', 'patch'].indexOf(config.method) !== -1) {
    config.headers.setContentType('application/x-www-form-urlencoded', false);
  }

  const adapter = adapters.getAdapter(config.adapter || lib_defaults.adapter, config);

  return adapter(config).then(
    function onAdapterResolution(response) {
      throwIfCancellationRequested(config);

      // Expose the current response on config so that transformResponse can
      // attach it to any AxiosError it throws (e.g. on JSON parse failure).
      // We clean it up afterwards to avoid polluting the config object.
      config.response = response;
      try {
        response.data = transformData.call(config, config.transformResponse, response);
      } finally {
        delete config.response;
      }

      response.headers = core_AxiosHeaders.from(response.headers);

      return response;
    },
    function onAdapterRejection(reason) {
      if (!isCancel(reason)) {
        throwIfCancellationRequested(config);

        // Transform response data
        if (reason && reason.response) {
          config.response = reason.response;
          try {
            reason.response.data = transformData.call(
              config,
              config.transformResponse,
              reason.response
            );
          } finally {
            delete config.response;
          }
          reason.response.headers = core_AxiosHeaders.from(reason.response.headers);
        }
      }

      return Promise.reject(reason);
    }
  );
}

;// ./node_modules/axios/lib/helpers/validator.js





const validators = {};

// eslint-disable-next-line func-names
['object', 'boolean', 'number', 'function', 'string', 'symbol'].forEach((type, i) => {
  validators[type] = function validator(thing) {
    return typeof thing === type || 'a' + (i < 1 ? 'n ' : ' ') + type;
  };
});

const deprecatedWarnings = {};

/**
 * Transitional option validator
 *
 * @param {function|boolean?} validator - set to false if the transitional option has been removed
 * @param {string?} version - deprecated version / removed since version
 * @param {string?} message - some message with additional info
 *
 * @returns {function}
 */
validators.transitional = function transitional(validator, version, message) {
  function formatMessage(opt, desc) {
    return (
      '[Axios v' +
      (/* inlined export .VERSION */"1.18.1") +
      "] Transitional option '" +
      opt +
      "'" +
      desc +
      (message ? '. ' + message : '')
    );
  }

  // eslint-disable-next-line func-names
  return (value, opt, opts) => {
    if (validator === false) {
      throw new core_AxiosError(
        formatMessage(opt, ' has been removed' + (version ? ' in ' + version : '')),
        core_AxiosError.ERR_DEPRECATED
      );
    }

    if (version && !deprecatedWarnings[opt]) {
      deprecatedWarnings[opt] = true;
      // eslint-disable-next-line no-console
      console.warn(
        formatMessage(
          opt,
          ' has been deprecated since v' + version + ' and will be removed in the near future'
        )
      );
    }

    return validator ? validator(value, opt, opts) : true;
  };
};

validators.spelling = function spelling(correctSpelling) {
  return (value, opt) => {
    // eslint-disable-next-line no-console
    console.warn(`${opt} is likely a misspelling of ${correctSpelling}`);
    return true;
  };
};

/**
 * Assert object's properties type
 *
 * @param {object} options
 * @param {object} schema
 * @param {boolean?} allowUnknown
 *
 * @returns {object}
 */

function assertOptions(options, schema, allowUnknown) {
  if (typeof options !== 'object' || options === null) {
    throw new core_AxiosError('options must be an object', core_AxiosError.ERR_BAD_OPTION_VALUE);
  }
  const keys = Object.keys(options);
  let i = keys.length;
  while (i-- > 0) {
    const opt = keys[i];
    // Use hasOwnProperty so a polluted Object.prototype.<opt> cannot supply
    // a non-function validator and cause a TypeError.
    const validator = Object.prototype.hasOwnProperty.call(schema, opt) ? schema[opt] : undefined;
    if (validator) {
      const value = options[opt];
      const result = value === undefined || validator(value, opt, options);
      if (result !== true) {
        throw new core_AxiosError(
          'option ' + opt + ' must be ' + result,
          core_AxiosError.ERR_BAD_OPTION_VALUE
        );
      }
      continue;
    }
    if (allowUnknown !== true) {
      throw new core_AxiosError('Unknown option ' + opt, core_AxiosError.ERR_BAD_OPTION);
    }
  }
}

/* harmony default export */ const validator = ({
  assertOptions,
  validators,
});

;// ./node_modules/axios/lib/core/Axios.js












const Axios_validators = validator.validators;

/**
 * Create a new instance of Axios
 *
 * @param {Object} instanceConfig The default config for the instance
 *
 * @return {Axios} A new instance of Axios
 */
class Axios {
  constructor(instanceConfig) {
    this.defaults = instanceConfig || {};
    this.interceptors = {
      request: new core_InterceptorManager(),
      response: new core_InterceptorManager(),
    };
  }

  /**
   * Dispatch a request
   *
   * @param {String|Object} configOrUrl The config specific for this request (merged with this.defaults)
   * @param {?Object} config
   *
   * @returns {Promise} The Promise to be fulfilled
   */
  async request(configOrUrl, config) {
    try {
      return await this._request(configOrUrl, config);
    } catch (err) {
      if (err instanceof Error) {
        let dummy = {};

        Error.captureStackTrace ? Error.captureStackTrace(dummy) : (dummy = new Error());

        // slice off the Error: ... line
        const stack = (() => {
          if (!dummy.stack) {
            return '';
          }

          const firstNewlineIndex = dummy.stack.indexOf('\n');

          return firstNewlineIndex === -1 ? '' : dummy.stack.slice(firstNewlineIndex + 1);
        })();
        try {
          if (!err.stack) {
            err.stack = stack;
            // match without the 2 top stack lines
          } else if (stack) {
            const firstNewlineIndex = stack.indexOf('\n');
            const secondNewlineIndex =
              firstNewlineIndex === -1 ? -1 : stack.indexOf('\n', firstNewlineIndex + 1);
            const stackWithoutTwoTopLines =
              secondNewlineIndex === -1 ? '' : stack.slice(secondNewlineIndex + 1);

            if (!String(err.stack).endsWith(stackWithoutTwoTopLines)) {
              err.stack += '\n' + stack;
            }
          }
        } catch (e) {
          // ignore the case where "stack" is an un-writable property
        }
      }

      throw err;
    }
  }

  _request(configOrUrl, config) {
    /*eslint no-param-reassign:0*/
    // Allow for axios('example/url'[, config]) a la fetch API
    if (typeof configOrUrl === 'string') {
      config = config || {};
      config.url = configOrUrl;
    } else {
      config = configOrUrl || {};
    }

    config = mergeConfig(this.defaults, config);

    const { transitional, paramsSerializer, headers } = config;

    if (transitional !== undefined) {
      validator.assertOptions(
        transitional,
        {
          silentJSONParsing: Axios_validators.transitional(Axios_validators.boolean),
          forcedJSONParsing: Axios_validators.transitional(Axios_validators.boolean),
          clarifyTimeoutError: Axios_validators.transitional(Axios_validators.boolean),
          legacyInterceptorReqResOrdering: Axios_validators.transitional(Axios_validators.boolean),
          advertiseZstdAcceptEncoding: Axios_validators.transitional(Axios_validators.boolean),
          validateStatusUndefinedResolves: Axios_validators.transitional(Axios_validators.boolean),
        },
        false
      );
    }

    if (paramsSerializer != null) {
      if (utils.isFunction(paramsSerializer)) {
        config.paramsSerializer = {
          serialize: paramsSerializer,
        };
      } else {
        validator.assertOptions(
          paramsSerializer,
          {
            encode: Axios_validators.function,
            serialize: Axios_validators.function,
          },
          true
        );
      }
    }

    // Set config.allowAbsoluteUrls
    if (config.allowAbsoluteUrls !== undefined) {
      // do nothing
    } else if (this.defaults.allowAbsoluteUrls !== undefined) {
      config.allowAbsoluteUrls = this.defaults.allowAbsoluteUrls;
    } else {
      config.allowAbsoluteUrls = true;
    }

    validator.assertOptions(
      config,
      {
        baseUrl: Axios_validators.spelling('baseURL'),
        withXsrfToken: Axios_validators.spelling('withXSRFToken'),
      },
      true
    );

    // Set config.method
    config.method = (config.method || this.defaults.method || 'get').toLowerCase();

    // Flatten headers
    let contextHeaders = headers && utils.merge(headers.common, headers[config.method]);

    headers &&
      utils.forEach(['delete', 'get', 'head', 'post', 'put', 'patch', 'query', 'common'], (method) => {
        delete headers[method];
      });

    config.headers = core_AxiosHeaders.concat(contextHeaders, headers);

    // filter out skipped interceptors
    const requestInterceptorChain = [];
    let synchronousRequestInterceptors = true;
    this.interceptors.request.forEach(function unshiftRequestInterceptors(interceptor) {
      if (typeof interceptor.runWhen === 'function' && interceptor.runWhen(config) === false) {
        return;
      }

      synchronousRequestInterceptors = synchronousRequestInterceptors && interceptor.synchronous;

      const transitional = config.transitional || defaults_transitional;
      const legacyInterceptorReqResOrdering =
        transitional && transitional.legacyInterceptorReqResOrdering;

      if (legacyInterceptorReqResOrdering) {
        requestInterceptorChain.unshift(interceptor.fulfilled, interceptor.rejected);
      } else {
        requestInterceptorChain.push(interceptor.fulfilled, interceptor.rejected);
      }
    });

    const responseInterceptorChain = [];
    this.interceptors.response.forEach(function pushResponseInterceptors(interceptor) {
      responseInterceptorChain.push(interceptor.fulfilled, interceptor.rejected);
    });

    let promise;
    let i = 0;
    let len;

    if (!synchronousRequestInterceptors) {
      const chain = [dispatchRequest.bind(this), undefined];
      chain.unshift(...requestInterceptorChain);
      chain.push(...responseInterceptorChain);
      len = chain.length;

      promise = Promise.resolve(config);

      while (i < len) {
        promise = promise.then(chain[i++], chain[i++]);
      }

      return promise;
    }

    len = requestInterceptorChain.length;

    let newConfig = config;

    while (i < len) {
      const onFulfilled = requestInterceptorChain[i++];
      const onRejected = requestInterceptorChain[i++];
      try {
        newConfig = onFulfilled(newConfig);
      } catch (error) {
        onRejected.call(this, error);
        break;
      }
    }

    try {
      promise = dispatchRequest.call(this, newConfig);
    } catch (error) {
      return Promise.reject(error);
    }

    i = 0;
    len = responseInterceptorChain.length;

    while (i < len) {
      promise = promise.then(responseInterceptorChain[i++], responseInterceptorChain[i++]);
    }

    return promise;
  }

  getUri(config) {
    config = mergeConfig(this.defaults, config);
    const fullPath = buildFullPath(config.baseURL, config.url, config.allowAbsoluteUrls, config);
    return buildURL(fullPath, config.params, config.paramsSerializer);
  }
}

// Provide aliases for supported request methods
utils.forEach(['delete', 'get', 'head', 'options'], function forEachMethodNoData(method) {
  /*eslint func-names:0*/
  Axios.prototype[method] = function (url, config) {
    return this.request(
      mergeConfig(config || {}, {
        method,
        url,
        data: config && utils.hasOwnProp(config, 'data') ? config.data : undefined,
      })
    );
  };
});

utils.forEach(['post', 'put', 'patch', 'query'], function forEachMethodWithData(method) {
  function generateHTTPMethod(isForm) {
    return function httpMethod(url, data, config) {
      return this.request(
        mergeConfig(config || {}, {
          method,
          headers: isForm
            ? {
                'Content-Type': 'multipart/form-data',
              }
            : {},
          url,
          data,
        })
      );
    };
  }

  Axios.prototype[method] = generateHTTPMethod();

  // QUERY is a safe/idempotent read method; multipart form bodies don't fit
  // its semantics, so no queryForm shorthand is generated.
  if (method !== 'query') {
    Axios.prototype[method + 'Form'] = generateHTTPMethod(true);
  }
});

/* harmony default export */ const core_Axios = (Axios);

;// ./node_modules/axios/lib/cancel/CancelToken.js




/**
 * A `CancelToken` is an object that can be used to request cancellation of an operation.
 *
 * @param {Function} executor The executor function.
 *
 * @returns {CancelToken}
 */
class CancelToken {
  constructor(executor) {
    if (typeof executor !== 'function') {
      throw new TypeError('executor must be a function.');
    }

    let resolvePromise;

    this.promise = new Promise(function promiseExecutor(resolve) {
      resolvePromise = resolve;
    });

    const token = this;

    // eslint-disable-next-line func-names
    this.promise.then((cancel) => {
      if (!token._listeners) return;

      let i = token._listeners.length;

      while (i-- > 0) {
        token._listeners[i](cancel);
      }
      token._listeners = null;
    });

    // eslint-disable-next-line func-names
    this.promise.then = (onfulfilled) => {
      let _resolve;
      // eslint-disable-next-line func-names
      const promise = new Promise((resolve) => {
        token.subscribe(resolve);
        _resolve = resolve;
      }).then(onfulfilled);

      promise.cancel = function reject() {
        token.unsubscribe(_resolve);
      };

      return promise;
    };

    executor(function cancel(message, config, request) {
      if (token.reason) {
        // Cancellation has already been requested
        return;
      }

      token.reason = new cancel_CanceledError(message, config, request);
      resolvePromise(token.reason);
    });
  }

  /**
   * Throws a `CanceledError` if cancellation has been requested.
   */
  throwIfRequested() {
    if (this.reason) {
      throw this.reason;
    }
  }

  /**
   * Subscribe to the cancel signal
   */

  subscribe(listener) {
    if (this.reason) {
      listener(this.reason);
      return;
    }

    if (this._listeners) {
      this._listeners.push(listener);
    } else {
      this._listeners = [listener];
    }
  }

  /**
   * Unsubscribe from the cancel signal
   */

  unsubscribe(listener) {
    if (!this._listeners) {
      return;
    }
    const index = this._listeners.indexOf(listener);
    if (index !== -1) {
      this._listeners.splice(index, 1);
    }
  }

  toAbortSignal() {
    const controller = new AbortController();

    const abort = (err) => {
      controller.abort(err);
    };

    this.subscribe(abort);

    controller.signal.unsubscribe = () => this.unsubscribe(abort);

    return controller.signal;
  }

  /**
   * Returns an object that contains a new `CancelToken` and a function that, when called,
   * cancels the `CancelToken`.
   */
  static source() {
    let cancel;
    const token = new CancelToken(function executor(c) {
      cancel = c;
    });
    return {
      token,
      cancel,
    };
  }
}

/* harmony default export */ const cancel_CancelToken = (CancelToken);

;// ./node_modules/axios/lib/helpers/spread.js


/**
 * Syntactic sugar for invoking a function and expanding an array for arguments.
 *
 * Common use case would be to use `Function.prototype.apply`.
 *
 *  ```js
 *  function f(x, y, z) {}
 *  const args = [1, 2, 3];
 *  f.apply(null, args);
 *  ```
 *
 * With `spread` this example can be re-written.
 *
 *  ```js
 *  spread(function(x, y, z) {})([1, 2, 3]);
 *  ```
 *
 * @param {Function} callback
 *
 * @returns {Function}
 */
function spread(callback) {
  return function wrap(arr) {
    return callback.apply(null, arr);
  };
}

;// ./node_modules/axios/lib/helpers/isAxiosError.js




/**
 * Determines whether the payload is an error thrown by Axios
 *
 * @param {*} payload The value to test
 *
 * @returns {boolean} True if the payload is an error thrown by Axios, otherwise false
 */
function isAxiosError(payload) {
  return utils.isObject(payload) && payload.isAxiosError === true;
}

;// ./node_modules/axios/lib/helpers/HttpStatusCode.js
const HttpStatusCode = {
  Continue: 100,
  SwitchingProtocols: 101,
  Processing: 102,
  EarlyHints: 103,
  Ok: 200,
  Created: 201,
  Accepted: 202,
  NonAuthoritativeInformation: 203,
  NoContent: 204,
  ResetContent: 205,
  PartialContent: 206,
  MultiStatus: 207,
  AlreadyReported: 208,
  ImUsed: 226,
  MultipleChoices: 300,
  MovedPermanently: 301,
  Found: 302,
  SeeOther: 303,
  NotModified: 304,
  UseProxy: 305,
  Unused: 306,
  TemporaryRedirect: 307,
  PermanentRedirect: 308,
  BadRequest: 400,
  Unauthorized: 401,
  PaymentRequired: 402,
  Forbidden: 403,
  NotFound: 404,
  MethodNotAllowed: 405,
  NotAcceptable: 406,
  ProxyAuthenticationRequired: 407,
  RequestTimeout: 408,
  Conflict: 409,
  Gone: 410,
  LengthRequired: 411,
  PreconditionFailed: 412,
  PayloadTooLarge: 413,
  UriTooLong: 414,
  UnsupportedMediaType: 415,
  RangeNotSatisfiable: 416,
  ExpectationFailed: 417,
  ImATeapot: 418,
  MisdirectedRequest: 421,
  UnprocessableEntity: 422,
  Locked: 423,
  FailedDependency: 424,
  TooEarly: 425,
  UpgradeRequired: 426,
  PreconditionRequired: 428,
  TooManyRequests: 429,
  RequestHeaderFieldsTooLarge: 431,
  UnavailableForLegalReasons: 451,
  InternalServerError: 500,
  NotImplemented: 501,
  BadGateway: 502,
  ServiceUnavailable: 503,
  GatewayTimeout: 504,
  HttpVersionNotSupported: 505,
  VariantAlsoNegotiates: 506,
  InsufficientStorage: 507,
  LoopDetected: 508,
  NotExtended: 510,
  NetworkAuthenticationRequired: 511,
  WebServerIsDown: 521,
  ConnectionTimedOut: 522,
  OriginIsUnreachable: 523,
  TimeoutOccurred: 524,
  SslHandshakeFailed: 525,
  InvalidSslCertificate: 526,
};

Object.entries(HttpStatusCode).forEach(([key, value]) => {
  HttpStatusCode[value] = key;
});

/* harmony default export */ const helpers_HttpStatusCode = (HttpStatusCode);

;// ./node_modules/axios/lib/axios.js




















/**
 * Create an instance of Axios
 *
 * @param {Object} defaultConfig The default config for the instance
 *
 * @returns {Axios} A new instance of Axios
 */
function createInstance(defaultConfig) {
  const context = new core_Axios(defaultConfig);
  const instance = bind(core_Axios.prototype.request, context);

  // Copy axios.prototype to instance
  utils.extend(instance, core_Axios.prototype, context, { allOwnKeys: true });

  // Copy context to instance
  utils.extend(instance, context, null, { allOwnKeys: true });

  // Factory for creating new instances
  instance.create = function create(instanceConfig) {
    return createInstance(mergeConfig(defaultConfig, instanceConfig));
  };

  return instance;
}

// Create the default instance to be exported
const axios = createInstance(lib_defaults);

// Expose Axios class to allow class inheritance
axios.Axios = core_Axios;

// Expose Cancel & CancelToken
axios.CanceledError = cancel_CanceledError;
axios.CancelToken = cancel_CancelToken;
axios.isCancel = isCancel;
axios.VERSION = (/* inlined export .VERSION */"1.18.1");
axios.toFormData = helpers_toFormData;

// Expose AxiosError class
axios.AxiosError = core_AxiosError;

// alias for CanceledError for backward compatibility
axios.Cancel = axios.CanceledError;

// Expose all/spread
axios.all = function all(promises) {
  return Promise.all(promises);
};

axios.spread = spread;

// Expose isAxiosError
axios.isAxiosError = isAxiosError;

// Expose mergeConfig
axios.mergeConfig = mergeConfig;

axios.AxiosHeaders = core_AxiosHeaders;

axios.formToJSON = (thing) => helpers_formDataToJSON(utils.isHTMLForm(thing) ? new FormData(thing) : thing);

axios.getAdapter = adapters.getAdapter;

axios.HttpStatusCode = helpers_HttpStatusCode;

axios.default = axios;

// this module should only have a default export
/* harmony default export */ const lib_axios = (axios);

;// ./assets/src/axios/requestConfig.js
/* unused harmony import specifier */ var requestConfig_axios;
function requestConfig_typeof(o) { "@babel/helpers - typeof"; return requestConfig_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, requestConfig_typeof(o); }
var _authorsy, _authorsy2;
function requestConfig_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function requestConfig_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? requestConfig_ownKeys(Object(t), !0).forEach(function (r) { requestConfig_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : requestConfig_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function requestConfig_defineProperty(e, r, t) { return (r = requestConfig_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function requestConfig_toPropertyKey(t) { var i = requestConfig_toPrimitive(t, "string"); return "symbol" == requestConfig_typeof(i) ? i : i + ""; }
function requestConfig_toPrimitive(t, r) { if ("object" != requestConfig_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != requestConfig_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }

var notification = window.antd.notification;
lib_axios.defaults.baseURL = (_authorsy = authorsy) === null || _authorsy === void 0 ? void 0 : _authorsy.site_url;
lib_axios.defaults.headers = {
  "X-WP-Nonce": (_authorsy2 = authorsy) === null || _authorsy2 === void 0 ? void 0 : _authorsy2.nonce
};
var CANCEL_TOKEN_SOURCE = lib_axios.CancelToken.source();
function generateNewCancelTokenSource() {
  CANCEL_TOKEN_SOURCE = requestConfig_axios.CancelToken.source();
}
lib_axios.interceptors.response.use(function (res) {
  var _res$config, _res$data;
  if ((res === null || res === void 0 || (_res$config = res.config) === null || _res$config === void 0 ? void 0 : _res$config.method) !== "get" && res !== null && res !== void 0 && (_res$data = res.data) !== null && _res$data !== void 0 && _res$data.message) {
    var _res$config2, _res$data2;
    //To stop toast for any post or put request, add stopToast: true in params of request
    if (res !== null && res !== void 0 && (_res$config2 = res.config) !== null && _res$config2 !== void 0 && (_res$config2 = _res$config2.params) !== null && _res$config2 !== void 0 && _res$config2.stopToast) return res;
    notification.success({
      message: res === null || res === void 0 || (_res$data2 = res.data) === null || _res$data2 === void 0 ? void 0 : _res$data2.message,
      // description: "Something went wrong! please try again.",
      placement: "topRight"
    });
  }
  return res;
}, function (err) {
  if (err.name && err.name == "AxiosError") {
    var _err$response;
    //Error alet err?.response?.data?.message
    notification.error({
      message: err === null || err === void 0 || (_err$response = err.response) === null || _err$response === void 0 || (_err$response = _err$response.data) === null || _err$response === void 0 ? void 0 : _err$response.message,
      // description: "Something went wrong! please try again.",
      placement: "topRight"
    });
  }
  throw new Error("Hell");
});
var request = function request(url, config) {
  return lib_axios.request(requestConfig_objectSpread({
    url: url
  }, config));
};
var finishPendingRequests = function finishPendingRequests(cancellationReason) {
  CANCEL_TOKEN_SOURCE.cancel(cancellationReason);
  generateNewCancelTokenSource();
};

;// ./assets/src/admin/services/apiEndPoints.js
var apiEndpoint = {
  settings: {
    settings: "/wp-json/authorsy/v1/settings",
    authorPlugins: "/wp-json/authorsy/v1/author-plugins"
  },
  authors: {
    author: "/wp-json/authorsy/v1/author",
    duplicateAuthor: "/wp-json/authorsy/v1/author/duplicate",
    search: "/wp-json/authorsy/v1/author/search"
  }
};
;// ./assets/src/admin/services/generalSettings.js
function _regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return _regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, _regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, _regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), _regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", _regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), _regeneratorDefine2(u), _regeneratorDefine2(u, o, "Generator"), _regeneratorDefine2(u, n, function () { return this; }), _regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function _regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } _regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { _regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, _regeneratorDefine2(e, r, n, t); }
function asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function _asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }


var generalSettings = /*#__PURE__*/function () {
  var _ref = _asyncToGenerator(/*#__PURE__*/_regenerator().m(function _callee(config) {
    return _regenerator().w(function (_context) {
      while (1) switch (_context.n) {
        case 0:
          return _context.a(2, request(apiEndpoint.settings.settings, config));
      }
    }, _callee);
  }));
  return function generalSettings(_x) {
    return _ref.apply(this, arguments);
  };
}();
var getAuthorPlugins = /*#__PURE__*/function () {
  var _ref2 = _asyncToGenerator(/*#__PURE__*/_regenerator().m(function _callee2(config) {
    return _regenerator().w(function (_context2) {
      while (1) switch (_context2.n) {
        case 0:
          return _context2.a(2, request(apiEndpoint.settings.authorPlugins, config));
      }
    }, _callee2);
  }));
  return function getAuthorPlugins(_x2) {
    return _ref2.apply(this, arguments);
  };
}();

;// ./assets/images/style1.jpg
/* harmony default export */ const style1 = (__webpack_require__.p + "assets/images/style1.jpg");
;// ./assets/images/style2.jpg
/* harmony default export */ const style2 = (__webpack_require__.p + "assets/images/style2.jpg");
;// ./assets/src/admin/components/ColorPickerSetting.js
function ColorPickerSetting_typeof(o) { "@babel/helpers - typeof"; return ColorPickerSetting_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, ColorPickerSetting_typeof(o); }
function ColorPickerSetting_defineProperty(e, r, t) { return (r = ColorPickerSetting_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function ColorPickerSetting_toPropertyKey(t) { var i = ColorPickerSetting_toPrimitive(t, "string"); return "symbol" == ColorPickerSetting_typeof(i) ? i : i + ""; }
function ColorPickerSetting_toPrimitive(t, r) { if ("object" != ColorPickerSetting_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != ColorPickerSetting_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function _slicedToArray(r, e) { return _arrayWithHoles(r) || _iterableToArrayLimit(r, e) || _unsupportedIterableToArray(r, e) || _nonIterableRest(); }
function _nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function _unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return _arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? _arrayLikeToArray(r, a) : void 0; } }
function _arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function _iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function _arrayWithHoles(r) { if (Array.isArray(r)) return r; }



function ColorPickerSettings(_ref) {
  var name = _ref.name,
    defaultColor = _ref.defaultColor,
    onColorChange = _ref.onColorChange;
  var colorPickerInput = (0,external_React_namespaceObject.useRef)(null);
  var _useStateValue = useStateValue(),
    _useStateValue2 = _slicedToArray(_useStateValue, 2),
    settingsReducer = _useStateValue2[0].settings,
    dispatch = _useStateValue2[1];
  var settings = settingsReducer.settings;
  (0,external_React_namespaceObject.useEffect)(function () {
    jQuery(colorPickerInput.current).wpColorPicker({
      change: function change(event, ui) {
        var newColor = ui.color.toString();
        dispatch({
          type: actions.SET_SETTINGS,
          payload: ColorPickerSetting_defineProperty({}, name, newColor)
        });
        onColorChange(newColor); // Call the callback to update the color data in the parent
      }
    });
  }, []);
  var handleChange = function handleChange(event) {
    var newValue = event.target.value;
    dispatch({
      type: actions.SET_SETTINGS,
      payload: ColorPickerSetting_defineProperty({}, name, newValue)
    });
    onColorChange(newValue); // Call the callback to update the color data in the parent
  };
  return /*#__PURE__*/external_React_default().createElement("div", {
    className: "ea-color-picker"
  }, /*#__PURE__*/external_React_default().createElement("input", {
    type: "text",
    ref: colorPickerInput,
    onChange: handleChange,
    value: settings && settings[name] ? settings[name] : defaultColor
  }));
}
/* harmony default export */ const ColorPickerSetting = (ColorPickerSettings);
;// ./assets/src/admin/components/GoProButton.js
var GoProButton_window$antd = window.antd,
  GoProButton_Button = GoProButton_window$antd.Button,
  Alert = GoProButton_window$antd.Alert,
  Tooltip = GoProButton_window$antd.Tooltip;
var GoProButton_ = wp.i18n.__;
/**
 * This component is return go button that button open authorsy site.
 * @param {*} param0
 * @returns
 */

function GoProButton(_ref) {
  var className = _ref.className;
  // authorsy pro url link
  // const easyAuthorSiteUrl = window?.authorsy?.demo_url;
  return /*#__PURE__*/React.createElement(Tooltip, {
    title: "Upgrade Pro to get more features"
  }, /*#__PURE__*/React.createElement(Alert, {
    message: "Upgrade Pro",
    type: "info",
    showIcon: true
  }));
}
/* harmony default export */ const components_GoProButton = (GoProButton);
;// ./assets/src/admin/pages/settings/layoutCustomize/ProfileOption.js
var ProfileOption_React = window.React;
var ProfileOption_window$antd = window.antd,
  ProfileOption_Form = ProfileOption_window$antd.Form,
  Collapse = ProfileOption_window$antd.Collapse,
  Typography = ProfileOption_window$antd.Typography,
  Switch = ProfileOption_window$antd.Switch,
  InputNumber = ProfileOption_window$antd.InputNumber;
var Title = Typography.Title,
  Text = Typography.Text;
var ProfileOption_ = wp.i18n.__;


function ProfileOption() {
  return /*#__PURE__*/ProfileOption_React.createElement(ProfileOption_React.Fragment, null, /*#__PURE__*/ProfileOption_React.createElement(ProfileOption_Form.Item, {
    label: ProfileOption_("Hide Profile Image", 'authorsy'),
    name: "hide_profile_image",
    colon: false,
    labelCol: {
      span: 18
    },
    valuePropName: "checked",
    tooltip: ProfileOption_("Hide profile image", 'authorsy')
  }, /*#__PURE__*/ProfileOption_React.createElement(Switch, null)), /*#__PURE__*/ProfileOption_React.createElement(ProfileOption_Form.Item, {
    label: ProfileOption_("Border Radius", 'authorsy'),
    name: "avater_radius",
    className: "mb-0",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: ProfileOption_("Set profile image border radius", 'authorsy')
  }, /*#__PURE__*/ProfileOption_React.createElement(InputNumber, {
    addonAfter: "px"
  })));
}
/* harmony default export */ const layoutCustomize_ProfileOption = (ProfileOption);
;// ./assets/src/admin/pages/settings/layoutCustomize/AuthorNameOption.js
var AuthorNameOption_React = window.React;
var AuthorNameOption_window$antd = window.antd,
  AuthorNameOption_Form = AuthorNameOption_window$antd.Form,
  AuthorNameOption_Collapse = AuthorNameOption_window$antd.Collapse,
  AuthorNameOption_Typography = AuthorNameOption_window$antd.Typography,
  AuthorNameOption_Switch = AuthorNameOption_window$antd.Switch,
  AuthorNameOption_InputNumber = AuthorNameOption_window$antd.InputNumber,
  Row = AuthorNameOption_window$antd.Row,
  Col = AuthorNameOption_window$antd.Col;
var AuthorNameOption_Title = AuthorNameOption_Typography.Title,
  AuthorNameOption_Text = AuthorNameOption_Typography.Text;
var AuthorNameOption_ = wp.i18n.__;


function AuthorNameOption() {
  var _window;
  return /*#__PURE__*/AuthorNameOption_React.createElement(AuthorNameOption_React.Fragment, null, /*#__PURE__*/AuthorNameOption_React.createElement(AuthorNameOption_Form.Item, {
    label: AuthorNameOption_("Font Size", 'authorsy'),
    name: "title_size",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: AuthorNameOption_("Font Size", 'authorsy')
  }, /*#__PURE__*/AuthorNameOption_React.createElement(AuthorNameOption_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/AuthorNameOption_React.createElement(AuthorNameOption_Form.Item, {
    label: AuthorNameOption_("Margin Bottom", 'authorsy'),
    name: "title_mb",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: AuthorNameOption_("Set Title Margin Bottom", 'authorsy')
  }, /*#__PURE__*/AuthorNameOption_React.createElement(AuthorNameOption_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/AuthorNameOption_React.createElement(Row, {
    gutter: [16, 16]
  }, /*#__PURE__*/AuthorNameOption_React.createElement(Col, {
    span: 18
  }, /*#__PURE__*/AuthorNameOption_React.createElement(AuthorNameOption_Title, {
    level: 5,
    className: "mb-0"
  }, AuthorNameOption_("Title Color", 'authorsy'))), /*#__PURE__*/AuthorNameOption_React.createElement(Col, {
    span: 6
  }, /*#__PURE__*/AuthorNameOption_React.createElement("div", {
    className: "tt-color-setting",
    style: {
      position: "relative"
    }
  }, ((_window = window) === null || _window === void 0 || (_window = _window.authorsy) === null || _window === void 0 ? void 0 : _window.isPro) != "" ? /*#__PURE__*/AuthorNameOption_React.createElement(ColorPickerSetting, {
    name: "title_color",
    onColorChange: function onColorChange(key, value) {}
  }) : /*#__PURE__*/AuthorNameOption_React.createElement(components_GoProButton, null)))));
}
/* harmony default export */ const layoutCustomize_AuthorNameOption = (AuthorNameOption);
;// ./assets/src/admin/pages/settings/layoutCustomize/DesignationOption.js
var DesignationOption_React = window.React;
var DesignationOption_window$antd = window.antd,
  DesignationOption_Form = DesignationOption_window$antd.Form,
  DesignationOption_Typography = DesignationOption_window$antd.Typography,
  DesignationOption_Switch = DesignationOption_window$antd.Switch,
  DesignationOption_Row = DesignationOption_window$antd.Row,
  DesignationOption_Col = DesignationOption_window$antd.Col,
  DesignationOption_InputNumber = DesignationOption_window$antd.InputNumber;
var DesignationOption_Title = DesignationOption_Typography.Title,
  DesignationOption_Text = DesignationOption_Typography.Text;
var DesignationOption_ = wp.i18n.__;


function DesignationOption() {
  var _window;
  return /*#__PURE__*/DesignationOption_React.createElement(DesignationOption_React.Fragment, null, /*#__PURE__*/DesignationOption_React.createElement(DesignationOption_Form.Item, {
    label: DesignationOption_("Hide Designation", 'authorsy'),
    name: "hide_designation",
    colon: false,
    labelCol: {
      span: 18
    },
    valuePropName: "checked",
    tooltip: DesignationOption_("Hide Designation", 'authorsy')
  }, /*#__PURE__*/DesignationOption_React.createElement(DesignationOption_Switch, null)), /*#__PURE__*/DesignationOption_React.createElement(DesignationOption_Form.Item, {
    label: DesignationOption_("Font Size", 'authorsy'),
    name: "designation_font_size",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: DesignationOption_("Font Size", 'authorsy')
  }, /*#__PURE__*/DesignationOption_React.createElement(DesignationOption_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/DesignationOption_React.createElement(DesignationOption_Form.Item, {
    label: DesignationOption_("Margin Bottom", 'authorsy'),
    name: "designation_mb",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: DesignationOption_("Set Designation Margin Bottom", 'authorsy')
  }, /*#__PURE__*/DesignationOption_React.createElement(DesignationOption_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/DesignationOption_React.createElement(DesignationOption_Row, {
    gutter: [16, 16]
  }, /*#__PURE__*/DesignationOption_React.createElement(DesignationOption_Col, {
    span: 18
  }, /*#__PURE__*/DesignationOption_React.createElement(DesignationOption_Title, {
    level: 5,
    className: "mb-0"
  }, DesignationOption_("Designation Color", 'authorsy'))), /*#__PURE__*/DesignationOption_React.createElement(DesignationOption_Col, {
    span: 6
  }, /*#__PURE__*/DesignationOption_React.createElement("div", {
    className: "tt-color-setting",
    style: {
      position: "relative"
    }
  }, ((_window = window) === null || _window === void 0 || (_window = _window.authorsy) === null || _window === void 0 ? void 0 : _window.isPro) != "" ? /*#__PURE__*/DesignationOption_React.createElement(ColorPickerSetting, {
    name: "designation_color",
    onColorChange: function onColorChange(key, value) {}
  }) : /*#__PURE__*/DesignationOption_React.createElement(components_GoProButton, null)))));
}
/* harmony default export */ const layoutCustomize_DesignationOption = (DesignationOption);
;// ./assets/src/admin/pages/settings/layoutCustomize/DescriptionOption.js
var DescriptionOption_React = window.React;
var DescriptionOption_window$antd = window.antd,
  DescriptionOption_Form = DescriptionOption_window$antd.Form,
  DescriptionOption_Typography = DescriptionOption_window$antd.Typography,
  DescriptionOption_Switch = DescriptionOption_window$antd.Switch,
  DescriptionOption_Row = DescriptionOption_window$antd.Row,
  DescriptionOption_Col = DescriptionOption_window$antd.Col,
  DescriptionOption_InputNumber = DescriptionOption_window$antd.InputNumber;
var DescriptionOption_Title = DescriptionOption_Typography.Title,
  DescriptionOption_Text = DescriptionOption_Typography.Text;
var DescriptionOption_ = wp.i18n.__;


function DescriptionOption() {
  var _window;
  return /*#__PURE__*/DescriptionOption_React.createElement(DescriptionOption_React.Fragment, null, /*#__PURE__*/DescriptionOption_React.createElement(DescriptionOption_Form.Item, {
    label: DescriptionOption_("Hide Description", 'authorsy'),
    name: "hide_description",
    colon: false,
    labelCol: {
      span: 18
    },
    valuePropName: "checked",
    tooltip: DescriptionOption_("Hide description url", 'authorsy')
  }, /*#__PURE__*/DescriptionOption_React.createElement(DescriptionOption_Switch, null)), /*#__PURE__*/DescriptionOption_React.createElement(DescriptionOption_Form.Item, {
    label: DescriptionOption_("Font Size", 'authorsy'),
    name: "description_font_size",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: DescriptionOption_("Font Size", 'authorsy')
  }, /*#__PURE__*/DescriptionOption_React.createElement(DescriptionOption_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/DescriptionOption_React.createElement(DescriptionOption_Form.Item, {
    label: DescriptionOption_("Margin Bottom", 'authorsy'),
    name: "description_mb",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: DescriptionOption_("Set description margin bottom", 'authorsy')
  }, /*#__PURE__*/DescriptionOption_React.createElement(DescriptionOption_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/DescriptionOption_React.createElement(DescriptionOption_Row, {
    gutter: [16, 16]
  }, /*#__PURE__*/DescriptionOption_React.createElement(DescriptionOption_Col, {
    span: 18
  }, /*#__PURE__*/DescriptionOption_React.createElement(DescriptionOption_Title, {
    level: 5,
    className: "mb-0"
  }, DescriptionOption_("Color", 'authorsy'))), /*#__PURE__*/DescriptionOption_React.createElement(DescriptionOption_Col, {
    span: 6
  }, /*#__PURE__*/DescriptionOption_React.createElement("div", {
    className: "tt-color-setting",
    style: {
      position: "relative"
    }
  }, ((_window = window) === null || _window === void 0 || (_window = _window.authorsy) === null || _window === void 0 ? void 0 : _window.isPro) != "" ? /*#__PURE__*/DescriptionOption_React.createElement(ColorPickerSetting, {
    name: "description_color",
    onColorChange: function onColorChange(key, value) {}
  }) : /*#__PURE__*/DescriptionOption_React.createElement(components_GoProButton, null)))));
}
/* harmony default export */ const layoutCustomize_DescriptionOption = (DescriptionOption);
;// ./assets/src/admin/pages/settings/layoutCustomize/SocialOption.js
var SocialOption_React = window.React;
var SocialOption_window$antd = window.antd,
  SocialOption_Form = SocialOption_window$antd.Form,
  SocialOption_Typography = SocialOption_window$antd.Typography,
  SocialOption_Switch = SocialOption_window$antd.Switch,
  SocialOption_Row = SocialOption_window$antd.Row,
  SocialOption_Col = SocialOption_window$antd.Col,
  SocialOption_InputNumber = SocialOption_window$antd.InputNumber;
var SocialOption_Title = SocialOption_Typography.Title,
  SocialOption_Text = SocialOption_Typography.Text;
var SocialOption_ = wp.i18n.__;


function SocialOption() {
  return /*#__PURE__*/SocialOption_React.createElement(SocialOption_React.Fragment, null, /*#__PURE__*/SocialOption_React.createElement(SocialOption_Form.Item, {
    label: SocialOption_("Hide Social", 'authorsy'),
    name: "hide_social",
    colon: false,
    labelCol: {
      span: 18
    },
    valuePropName: "checked",
    tooltip: SocialOption_("Hide social", 'authorsy')
  }, /*#__PURE__*/SocialOption_React.createElement(SocialOption_Switch, null)), /*#__PURE__*/SocialOption_React.createElement(SocialOption_Form.Item, {
    label: SocialOption_("Social Style", 'authorsy'),
    name: "social_style",
    colon: false,
    labelCol: {
      span: 16
    }
  }, wp.hooks.applyFilters('social_style', /*#__PURE__*/SocialOption_React.createElement(components_GoProButton, null))), /*#__PURE__*/SocialOption_React.createElement(SocialOption_Form.Item, {
    label: SocialOption_("Font Size", 'authorsy'),
    name: "social_font_size",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: SocialOption_("Font Size", 'authorsy')
  }, /*#__PURE__*/SocialOption_React.createElement(SocialOption_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/SocialOption_React.createElement(SocialOption_Form.Item, {
    label: SocialOption_("Space Between", 'authorsy'),
    name: "social_space_between",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: SocialOption_("Set social space between", 'authorsy')
  }, /*#__PURE__*/SocialOption_React.createElement(SocialOption_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/SocialOption_React.createElement(SocialOption_Form.Item, {
    label: SocialOption_("Width", 'authorsy'),
    name: "social_width",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: SocialOption_("Set social width", 'authorsy')
  }, /*#__PURE__*/SocialOption_React.createElement(SocialOption_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/SocialOption_React.createElement(SocialOption_Form.Item, {
    label: SocialOption_("Height", 'authorsy'),
    name: "social_height",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: SocialOption_("Set social height", 'authorsy')
  }, /*#__PURE__*/SocialOption_React.createElement(SocialOption_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/SocialOption_React.createElement(SocialOption_Form.Item, {
    label: SocialOption_("Border Radius", 'authorsy'),
    name: "social_border_radius",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: SocialOption_("Set social border radius", 'authorsy')
  }, /*#__PURE__*/SocialOption_React.createElement(SocialOption_InputNumber, {
    addonAfter: "px"
  })));
}
/* harmony default export */ const layoutCustomize_SocialOption = (SocialOption);
;// ./assets/src/admin/pages/settings/layoutCustomize/ExtraBioOption.js
var ExtraBioOption_React = window.React;
var ExtraBioOption_window$antd = window.antd,
  ExtraBioOption_Form = ExtraBioOption_window$antd.Form,
  ExtraBioOption_Typography = ExtraBioOption_window$antd.Typography,
  ExtraBioOption_Switch = ExtraBioOption_window$antd.Switch,
  ExtraBioOption_Row = ExtraBioOption_window$antd.Row,
  ExtraBioOption_Col = ExtraBioOption_window$antd.Col,
  ExtraBioOption_InputNumber = ExtraBioOption_window$antd.InputNumber;
var ExtraBioOption_Title = ExtraBioOption_Typography.Title,
  ExtraBioOption_Text = ExtraBioOption_Typography.Text;
var ExtraBioOption_ = wp.i18n.__;


function ExtraBioOption() {
  return /*#__PURE__*/ExtraBioOption_React.createElement(ExtraBioOption_React.Fragment, null, /*#__PURE__*/ExtraBioOption_React.createElement(ExtraBioOption_Form.Item, {
    label: ExtraBioOption_("Hide Extra Bio", 'authorsy'),
    name: "hide_extra_bio",
    colon: false,
    labelCol: {
      span: 18
    },
    valuePropName: "checked",
    tooltip: ExtraBioOption_("Hide extra_bio", 'authorsy')
  }, /*#__PURE__*/ExtraBioOption_React.createElement(ExtraBioOption_Switch, null)), /*#__PURE__*/ExtraBioOption_React.createElement(ExtraBioOption_Form.Item, {
    label: ExtraBioOption_("Title", 'authorsy'),
    name: "extra_bio_title",
    colon: false,
    labelCol: {
      span: 16
    }
  }, wp.hooks.applyFilters('extra_bio_title', /*#__PURE__*/ExtraBioOption_React.createElement(components_GoProButton, null))), /*#__PURE__*/ExtraBioOption_React.createElement(ExtraBioOption_Form.Item, {
    label: ExtraBioOption_("Extra Bio Style", 'authorsy'),
    name: "extra_bio_style",
    colon: false,
    labelCol: {
      span: 16
    }
  }, wp.hooks.applyFilters('extra_bio_style', /*#__PURE__*/ExtraBioOption_React.createElement(components_GoProButton, null))), /*#__PURE__*/ExtraBioOption_React.createElement(ExtraBioOption_Form.Item, {
    label: ExtraBioOption_("Font Size", 'authorsy'),
    name: "extra_bio_font_size",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: ExtraBioOption_("Font Size", 'authorsy')
  }, /*#__PURE__*/ExtraBioOption_React.createElement(ExtraBioOption_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/ExtraBioOption_React.createElement(ExtraBioOption_Form.Item, {
    label: ExtraBioOption_("Padding", 'authorsy'),
    name: "extra_bio_padding",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: ExtraBioOption_("Set padding", 'authorsy')
  }, /*#__PURE__*/ExtraBioOption_React.createElement(ExtraBioOption_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/ExtraBioOption_React.createElement(ExtraBioOption_Form.Item, {
    label: ExtraBioOption_("Space Between", 'authorsy'),
    name: "extra_bio_space_between",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: ExtraBioOption_("Set extra bio space between", 'authorsy')
  }, /*#__PURE__*/ExtraBioOption_React.createElement(ExtraBioOption_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/ExtraBioOption_React.createElement(ExtraBioOption_Form.Item, {
    label: ExtraBioOption_("Border Radius", 'authorsy'),
    name: "extra_bio_border_radius",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: ExtraBioOption_("Set extra bio border radius", 'authorsy')
  }, /*#__PURE__*/ExtraBioOption_React.createElement(ExtraBioOption_InputNumber, {
    addonAfter: "px"
  })));
}
/* harmony default export */ const layoutCustomize_ExtraBioOption = (ExtraBioOption);
;// ./assets/src/admin/pages/settings/layoutCustomize/AuthorBoxStyle.js
var AuthorBoxStyle_React = window.React;
var AuthorBoxStyle_window$antd = window.antd,
  AuthorBoxStyle_Form = AuthorBoxStyle_window$antd.Form,
  AuthorBoxStyle_Typography = AuthorBoxStyle_window$antd.Typography,
  AuthorBoxStyle_InputNumber = AuthorBoxStyle_window$antd.InputNumber,
  AuthorBoxStyle_Row = AuthorBoxStyle_window$antd.Row,
  AuthorBoxStyle_Col = AuthorBoxStyle_window$antd.Col;
var AuthorBoxStyle_Title = AuthorBoxStyle_Typography.Title,
  AuthorBoxStyle_Text = AuthorBoxStyle_Typography.Text;
var AuthorBoxStyle_ = wp.i18n.__;

function AuthorBoxStyle() {
  return /*#__PURE__*/AuthorBoxStyle_React.createElement(AuthorBoxStyle_React.Fragment, null, /*#__PURE__*/AuthorBoxStyle_React.createElement(AuthorBoxStyle_Form.Item, {
    label: AuthorBoxStyle_("Wrapper Padding", 'authorsy'),
    name: "box_padding",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: AuthorBoxStyle_("Set box padding", 'authorsy')
  }, /*#__PURE__*/AuthorBoxStyle_React.createElement(AuthorBoxStyle_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/AuthorBoxStyle_React.createElement(AuthorBoxStyle_Form.Item, {
    label: AuthorBoxStyle_("Box Border Radius", 'authorsy'),
    name: "box_border_radius",
    colon: false,
    labelCol: {
      span: 18
    },
    tooltip: AuthorBoxStyle_("Set box border radius", 'authorsy')
  }, /*#__PURE__*/AuthorBoxStyle_React.createElement(AuthorBoxStyle_InputNumber, {
    addonAfter: "px"
  })), /*#__PURE__*/AuthorBoxStyle_React.createElement(AuthorBoxStyle_Row, {
    gutter: [16, 16]
  }, /*#__PURE__*/AuthorBoxStyle_React.createElement(AuthorBoxStyle_Col, {
    span: 18
  }, /*#__PURE__*/AuthorBoxStyle_React.createElement(AuthorBoxStyle_Title, {
    level: 5,
    className: "mb-0"
  }, AuthorBoxStyle_("Box Background Color", 'authorsy'))), /*#__PURE__*/AuthorBoxStyle_React.createElement(AuthorBoxStyle_Col, {
    span: 6
  }, /*#__PURE__*/AuthorBoxStyle_React.createElement("div", {
    className: "tt-color-setting",
    style: {
      position: "relative"
    }
  }, /*#__PURE__*/AuthorBoxStyle_React.createElement(ColorPickerSetting, {
    name: "box_bg_color",
    onColorChange: function onColorChange(key, value) {}
  })))));
}
/* harmony default export */ const layoutCustomize_AuthorBoxStyle = (AuthorBoxStyle);
;// ./assets/src/admin/pages/settings/Layouts.js
function Layouts_typeof(o) { "@babel/helpers - typeof"; return Layouts_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, Layouts_typeof(o); }
function Layouts_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return Layouts_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (Layouts_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, Layouts_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, Layouts_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), Layouts_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", Layouts_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), Layouts_regeneratorDefine2(u), Layouts_regeneratorDefine2(u, o, "Generator"), Layouts_regeneratorDefine2(u, n, function () { return this; }), Layouts_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (Layouts_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function Layouts_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } Layouts_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { Layouts_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, Layouts_regeneratorDefine2(e, r, n, t); }
function Layouts_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function Layouts_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? Layouts_ownKeys(Object(t), !0).forEach(function (r) { Layouts_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : Layouts_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function Layouts_defineProperty(e, r, t) { return (r = Layouts_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function Layouts_toPropertyKey(t) { var i = Layouts_toPrimitive(t, "string"); return "symbol" == Layouts_typeof(i) ? i : i + ""; }
function Layouts_toPrimitive(t, r) { if ("object" != Layouts_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != Layouts_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function Layouts_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function Layouts_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { Layouts_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { Layouts_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function Layouts_slicedToArray(r, e) { return Layouts_arrayWithHoles(r) || Layouts_iterableToArrayLimit(r, e) || Layouts_unsupportedIterableToArray(r, e) || Layouts_nonIterableRest(); }
function Layouts_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function Layouts_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return Layouts_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? Layouts_arrayLikeToArray(r, a) : void 0; } }
function Layouts_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function Layouts_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function Layouts_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var Layouts_React = window.React;
var Layouts_window$antd = window.antd,
  Layouts_Button = Layouts_window$antd.Button,
  Layouts_Form = Layouts_window$antd.Form,
  Layouts_message = Layouts_window$antd.message,
  Skeleton = Layouts_window$antd.Skeleton,
  Layouts_Row = Layouts_window$antd.Row,
  Layouts_Collapse = Layouts_window$antd.Collapse,
  Layouts_Typography = Layouts_window$antd.Typography,
  Radio = Layouts_window$antd.Radio,
  Layouts_Tooltip = Layouts_window$antd.Tooltip;
var Panel = Layouts_Collapse.Panel;
var Layouts_Title = Layouts_Typography.Title,
  Layouts_Text = Layouts_Typography.Text;

var Layouts_ = wp.i18n.__;
var useState = Layouts_React.useState,
  useEffect = Layouts_React.useEffect;











function Layouts() {
  var _useStateValue = useStateValue(),
    _useStateValue2 = Layouts_slicedToArray(_useStateValue, 2),
    settingsReducer = _useStateValue2[0].settings,
    dispatch = _useStateValue2[1];
  var settings = settingsReducer.settings;
  var _useState = useState(false),
    _useState2 = Layouts_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var _Form$useForm = Layouts_Form.useForm(),
    _Form$useForm2 = Layouts_slicedToArray(_Form$useForm, 1),
    form = _Form$useForm2[0];

  /**
   * On finish method that can handle general settings
   * @param {Object} values
   */
  var onFinish = /*#__PURE__*/function () {
    var _ref = Layouts_asyncToGenerator(/*#__PURE__*/Layouts_regenerator().m(function _callee(values) {
      var _values, res;
      return Layouts_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            _values = Layouts_objectSpread(Layouts_objectSpread({}, values), {}, {
              primary_color: settings.primary_color,
              secondary_color: settings.secondary_color,
              title_color: settings === null || settings === void 0 ? void 0 : settings.title_color,
              designation_color: settings === null || settings === void 0 ? void 0 : settings.designation_color,
              description_color: settings === null || settings === void 0 ? void 0 : settings.description_color,
              box_bg_color: settings === null || settings === void 0 ? void 0 : settings.box_bg_color
            });
            setLoading(true);
            _context.n = 1;
            return generalSettings({
              method: "PUT",
              data: Layouts_objectSpread({}, _values)
            });
          case 1:
            res = _context.v;
            setLoading(false);
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function onFinish(_x) {
      return _ref.apply(this, arguments);
    };
  }();
  /**
   * On finish faild method that can handle author create faild
   * @param {Object} values
   */
  var onFinishFailed = function onFinishFailed(errorInfo) {
    Layouts_message.error(errorInfo);
  };
  if (!settings) {
    return /*#__PURE__*/Layouts_React.createElement(Skeleton, {
      active: true
    });
  }
  var copyToClipBored = function copyToClipBored(e) {
    navigator.clipboard.writeText("[authorsy-author-box]");
    Layouts_message.success({
      content: "Copied the shortcode",
      style: {
        marginTop: "5vh"
      }
    });
  };
  var styles = [{
    value: "style1",
    label: Layouts_("Box Style 1", "authorsy"),
    img: style1
  }, {
    value: "style2",
    label: Layouts_("Box Style 2", "authorsy"),
    img: style2
  }];
  var items = wp.hooks.applyFilters("author_layouts", styles);
  return /*#__PURE__*/Layouts_React.createElement(Layouts_React.Fragment, null, /*#__PURE__*/Layouts_React.createElement(Layouts_Form, {
    form: form,
    name: "settings",
    className: "ea-settings",
    layout: "horizontal",
    autoComplete: "off",
    onFinish: onFinish,
    onFinishFailed: onFinishFailed,
    initialValues: settings
  }, /*#__PURE__*/Layouts_React.createElement(Layouts_Form.Item, {
    className: "ea-form-input layouts-style mb-30",
    name: "select_layout",
    label: Layouts_("Select Layout", "authorsy"),
    labelCol: {
      span: 24
    }
  }, /*#__PURE__*/Layouts_React.createElement(Radio.Group, {
    defaultValue: "style1",
    className: "ea-layout"
  }, items === null || items === void 0 ? void 0 : items.map(function (item) {
    return /*#__PURE__*/Layouts_React.createElement(Radio.Button, {
      key: item.value,
      value: item.value
    }, /*#__PURE__*/Layouts_React.createElement(Layouts_Tooltip, {
      title: /*#__PURE__*/Layouts_React.createElement("img", {
        width: "100%",
        src: item.img,
        alt: item.label
      })
    }, item.label));
  }))), /*#__PURE__*/Layouts_React.createElement(Layouts_Title, {
    level: 5,
    className: "mb-20"
  }, " ", Layouts_("Layout Customize:", 'authorsy')), /*#__PURE__*/Layouts_React.createElement(Layouts_Collapse, {
    accordion: true,
    defaultActiveKey: ['0'],
    expandIconPosition: "end",
    className: "ea-customize-layout mb-20"
  }, /*#__PURE__*/Layouts_React.createElement(Panel, {
    header: /*#__PURE__*/Layouts_React.createElement(Layouts_React.Fragment, null, /*#__PURE__*/Layouts_React.createElement(Layouts_Title, {
      level: 5
    }, " ", Layouts_("Author Box Style", 'authorsy')), /*#__PURE__*/Layouts_React.createElement(Layouts_Text, null, Layouts_("Customize your author box", 'authorsy'))),
    key: "0"
  }, /*#__PURE__*/Layouts_React.createElement(layoutCustomize_AuthorBoxStyle, null)), /*#__PURE__*/Layouts_React.createElement(Panel, {
    header: /*#__PURE__*/Layouts_React.createElement(Layouts_React.Fragment, null, /*#__PURE__*/Layouts_React.createElement(Layouts_Title, {
      level: 5
    }, " ", Layouts_("Profile Image", 'authorsy')), /*#__PURE__*/Layouts_React.createElement(Layouts_Text, null, Layouts_("Customize your profile image", 'authorsy'))),
    key: "1"
  }, /*#__PURE__*/Layouts_React.createElement(layoutCustomize_ProfileOption, null)), /*#__PURE__*/Layouts_React.createElement(Panel, {
    header: /*#__PURE__*/Layouts_React.createElement(Layouts_React.Fragment, null, /*#__PURE__*/Layouts_React.createElement(Layouts_Title, {
      level: 5
    }, " ", Layouts_("Author Name", 'authorsy')), /*#__PURE__*/Layouts_React.createElement(Layouts_Text, null, Layouts_("Customize your Author title", 'authorsy'))),
    key: "2"
  }, /*#__PURE__*/Layouts_React.createElement(layoutCustomize_AuthorNameOption, null)), /*#__PURE__*/Layouts_React.createElement(Panel, {
    header: /*#__PURE__*/Layouts_React.createElement(Layouts_React.Fragment, null, /*#__PURE__*/Layouts_React.createElement(Layouts_Title, {
      level: 5
    }, " ", Layouts_("Designation", 'authorsy')), /*#__PURE__*/Layouts_React.createElement(Layouts_Text, null, Layouts_("Customize designation", 'authorsy'))),
    key: "3"
  }, /*#__PURE__*/Layouts_React.createElement(layoutCustomize_DesignationOption, null)), /*#__PURE__*/Layouts_React.createElement(Panel, {
    header: /*#__PURE__*/Layouts_React.createElement(Layouts_React.Fragment, null, /*#__PURE__*/Layouts_React.createElement(Layouts_Title, {
      level: 5
    }, " ", Layouts_("Description", 'authorsy')), /*#__PURE__*/Layouts_React.createElement(Layouts_Text, null, Layouts_("Customize author description", 'authorsy'))),
    key: "4"
  }, /*#__PURE__*/Layouts_React.createElement(layoutCustomize_DescriptionOption, null)), /*#__PURE__*/Layouts_React.createElement(Panel, {
    header: /*#__PURE__*/Layouts_React.createElement(Layouts_React.Fragment, null, /*#__PURE__*/Layouts_React.createElement(Layouts_Title, {
      level: 5
    }, " ", Layouts_("Social Links", 'authorsy')), /*#__PURE__*/Layouts_React.createElement(Layouts_Text, null, Layouts_("Customize social links", 'authorsy'))),
    key: "5"
  }, /*#__PURE__*/Layouts_React.createElement(layoutCustomize_SocialOption, null)), /*#__PURE__*/Layouts_React.createElement(Panel, {
    header: /*#__PURE__*/Layouts_React.createElement(Layouts_React.Fragment, null, /*#__PURE__*/Layouts_React.createElement(Layouts_Title, {
      level: 5
    }, " ", Layouts_("Extra Bio Link", 'authorsy')), /*#__PURE__*/Layouts_React.createElement(Layouts_Text, null, Layouts_("Customize author extra bio links", 'authorsy'))),
    key: "6"
  }, /*#__PURE__*/Layouts_React.createElement(layoutCustomize_ExtraBioOption, null))), /*#__PURE__*/Layouts_React.createElement(Layouts_Row, {
    justify: "end"
  }, /*#__PURE__*/Layouts_React.createElement("div", {
    onClick: copyToClipBored,
    style: {
      cursor: "pointer",
      marginRight: "30px"
    }
  }, /*#__PURE__*/Layouts_React.createElement(Layouts_Tooltip, {
    title: Layouts_("Copy Shortcode", "authorsy")
  }, /*#__PURE__*/Layouts_React.createElement(components_TextInput, {
    type: "text",
    size: "middle",
    readOnly: true,
    value: "[authorsy]"
  }))), /*#__PURE__*/Layouts_React.createElement(Layouts_Button, {
    type: "primary",
    htmlType: "submit",
    size: "large",
    loading: loading
  }, Layouts_("Save change", 'authorsy')))));
}
/* harmony default export */ const settings_Layouts = (Layouts);
;// ./assets/src/admin/pages/settings/hooks/useSettings.js
function useSettings_typeof(o) { "@babel/helpers - typeof"; return useSettings_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, useSettings_typeof(o); }
function useSettings_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return useSettings_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (useSettings_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, useSettings_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, useSettings_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), useSettings_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", useSettings_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), useSettings_regeneratorDefine2(u), useSettings_regeneratorDefine2(u, o, "Generator"), useSettings_regeneratorDefine2(u, n, function () { return this; }), useSettings_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (useSettings_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function useSettings_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } useSettings_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { useSettings_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, useSettings_regeneratorDefine2(e, r, n, t); }
function useSettings_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function useSettings_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? useSettings_ownKeys(Object(t), !0).forEach(function (r) { useSettings_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : useSettings_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function useSettings_defineProperty(e, r, t) { return (r = useSettings_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function useSettings_toPropertyKey(t) { var i = useSettings_toPrimitive(t, "string"); return "symbol" == useSettings_typeof(i) ? i : i + ""; }
function useSettings_toPrimitive(t, r) { if ("object" != useSettings_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != useSettings_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function useSettings_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function useSettings_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { useSettings_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { useSettings_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function useSettings_slicedToArray(r, e) { return useSettings_arrayWithHoles(r) || useSettings_iterableToArrayLimit(r, e) || useSettings_unsupportedIterableToArray(r, e) || useSettings_nonIterableRest(); }
function useSettings_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function useSettings_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return useSettings_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? useSettings_arrayLikeToArray(r, a) : void 0; } }
function useSettings_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function useSettings_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function useSettings_arrayWithHoles(r) { if (Array.isArray(r)) return r; }




function useSettings() {
  var _useStateValue = useStateValue(),
    _useStateValue2 = useSettings_slicedToArray(_useStateValue, 2),
    dispatch = _useStateValue2[1];
  var _useState = (0,external_React_namespaceObject.useState)(null),
    _useState2 = useSettings_slicedToArray(_useState, 2),
    error = _useState2[0],
    setError = _useState2[1];
  var _useState3 = (0,external_React_namespaceObject.useState)(false),
    _useState4 = useSettings_slicedToArray(_useState3, 2),
    loading = _useState4[0],
    setLoading = _useState4[1];
  var getSettingsData = /*#__PURE__*/function () {
    var _ref = useSettings_asyncToGenerator(/*#__PURE__*/useSettings_regenerator().m(function _callee() {
      var res, generalDataSetting, _t;
      return useSettings_regenerator().w(function (_context) {
        while (1) switch (_context.p = _context.n) {
          case 0:
            // start loading...
            setLoading(true);
            _context.p = 1;
            _context.n = 2;
            return generalSettings({
              method: "GET"
            });
          case 2:
            res = _context.v;
            generalDataSetting = res === null || res === void 0 ? void 0 : res.data;
            dispatch({
              type: actions.SET_SETTINGS,
              payload: useSettings_objectSpread({}, generalDataSetting)
            });
            _context.n = 4;
            break;
          case 3:
            _context.p = 3;
            _t = _context.v;
            setError(_t);
          case 4:
            _context.p = 4;
            setLoading(false);
            return _context.f(4);
          case 5:
            return _context.a(2);
        }
      }, _callee, null, [[1, 3, 4, 5]]);
    }));
    return function getSettingsData() {
      return _ref.apply(this, arguments);
    };
  }();
  return {
    getSettingsData: getSettingsData,
    error: error,
    loading: loading
  };
}
/* harmony default export */ const hooks_useSettings = (useSettings);
;// ./assets/src/admin/components/SelectInput.js
var SelectInput_excluded = ["className", "name", "label", "required", "rules", "labelCol", "wrapperCol", "labelAlign", "colon", "tooltip", "initialValue", "onChange"];
function SelectInput_extends() { return SelectInput_extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, SelectInput_extends.apply(null, arguments); }
function SelectInput_objectWithoutProperties(e, t) { if (null == e) return {}; var o, r, i = SelectInput_objectWithoutPropertiesLoose(e, t); if (Object.getOwnPropertySymbols) { var n = Object.getOwnPropertySymbols(e); for (r = 0; r < n.length; r++) o = n[r], -1 === t.indexOf(o) && {}.propertyIsEnumerable.call(e, o) && (i[o] = e[o]); } return i; }
function SelectInput_objectWithoutPropertiesLoose(r, e) { if (null == r) return {}; var t = {}; for (var n in r) if ({}.hasOwnProperty.call(r, n)) { if (-1 !== e.indexOf(n)) continue; t[n] = r[n]; } return t; }
var SelectInput_window$antd = window.antd,
  Select = SelectInput_window$antd.Select,
  SelectInput_Form = SelectInput_window$antd.Form;
function SelectInput(_ref) {
  var _props$data;
  var _ref$className = _ref.className,
    className = _ref$className === void 0 ? "" : _ref$className,
    name = _ref.name,
    _ref$label = _ref.label,
    label = _ref$label === void 0 ? "" : _ref$label,
    _ref$required = _ref.required,
    required = _ref$required === void 0 ? false : _ref$required,
    _ref$rules = _ref.rules,
    rules = _ref$rules === void 0 ? [] : _ref$rules,
    _ref$labelCol = _ref.labelCol,
    labelCol = _ref$labelCol === void 0 ? {} : _ref$labelCol,
    _ref$wrapperCol = _ref.wrapperCol,
    wrapperCol = _ref$wrapperCol === void 0 ? {} : _ref$wrapperCol,
    _ref$labelAlign = _ref.labelAlign,
    labelAlign = _ref$labelAlign === void 0 ? "" : _ref$labelAlign,
    _ref$colon = _ref.colon,
    colon = _ref$colon === void 0 ? "" : _ref$colon,
    _ref$tooltip = _ref.tooltip,
    tooltip = _ref$tooltip === void 0 ? "" : _ref$tooltip,
    initialValue = _ref.initialValue,
    onChange = _ref.onChange,
    props = SelectInput_objectWithoutProperties(_ref, SelectInput_excluded);
  return /*#__PURE__*/React.createElement(SelectInput_Form.Item, {
    className: "ea-input ".concat(className),
    label: label,
    labelCol: labelCol,
    wrapperCol: wrapperCol,
    name: name,
    colon: colon,
    labelAlign: labelAlign,
    rules: rules,
    tooltip: tooltip,
    initialValue: initialValue
  }, /*#__PURE__*/React.createElement(Select, SelectInput_extends({}, props, {
    size: "large",
    onChange: onChange
  }), props === null || props === void 0 || (_props$data = props.data) === null || _props$data === void 0 ? void 0 : _props$data.map(function (option, i) {
    return /*#__PURE__*/React.createElement(Option, {
      key: "props.key-".concat(i),
      value: option.value
    }, option.name);
  })));
}
/* harmony default export */ const components_SelectInput = (SelectInput);
;// ./assets/src/admin/pages/settings/forms/GeneralFrom.js
function GeneralFrom_typeof(o) { "@babel/helpers - typeof"; return GeneralFrom_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, GeneralFrom_typeof(o); }
function GeneralFrom_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return GeneralFrom_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (GeneralFrom_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, GeneralFrom_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, GeneralFrom_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), GeneralFrom_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", GeneralFrom_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), GeneralFrom_regeneratorDefine2(u), GeneralFrom_regeneratorDefine2(u, o, "Generator"), GeneralFrom_regeneratorDefine2(u, n, function () { return this; }), GeneralFrom_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (GeneralFrom_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function GeneralFrom_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } GeneralFrom_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { GeneralFrom_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, GeneralFrom_regeneratorDefine2(e, r, n, t); }
function GeneralFrom_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function GeneralFrom_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? GeneralFrom_ownKeys(Object(t), !0).forEach(function (r) { GeneralFrom_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : GeneralFrom_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function GeneralFrom_defineProperty(e, r, t) { return (r = GeneralFrom_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function GeneralFrom_toPropertyKey(t) { var i = GeneralFrom_toPrimitive(t, "string"); return "symbol" == GeneralFrom_typeof(i) ? i : i + ""; }
function GeneralFrom_toPrimitive(t, r) { if ("object" != GeneralFrom_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != GeneralFrom_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function GeneralFrom_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function GeneralFrom_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { GeneralFrom_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { GeneralFrom_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function GeneralFrom_slicedToArray(r, e) { return GeneralFrom_arrayWithHoles(r) || GeneralFrom_iterableToArrayLimit(r, e) || GeneralFrom_unsupportedIterableToArray(r, e) || GeneralFrom_nonIterableRest(); }
function GeneralFrom_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function GeneralFrom_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return GeneralFrom_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? GeneralFrom_arrayLikeToArray(r, a) : void 0; } }
function GeneralFrom_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function GeneralFrom_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function GeneralFrom_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var GeneralFrom_React = window.React;
var GeneralFrom_window$antd = window.antd,
  GeneralFrom_Button = GeneralFrom_window$antd.Button,
  GeneralFrom_Form = GeneralFrom_window$antd.Form,
  GeneralFrom_message = GeneralFrom_window$antd.message,
  GeneralFrom_Row = GeneralFrom_window$antd.Row,
  GeneralFrom_Col = GeneralFrom_window$antd.Col,
  GeneralFrom_Switch = GeneralFrom_window$antd.Switch,
  GeneralFrom_Typography = GeneralFrom_window$antd.Typography;
var GeneralFrom_Title = GeneralFrom_Typography.Title,
  GeneralFrom_Text = GeneralFrom_Typography.Text;

var GeneralFrom_ = wp.i18n.__;
var GeneralFrom_useState = GeneralFrom_React.useState,
  GeneralFrom_useEffect = GeneralFrom_React.useEffect;



function GeneralFrom() {
  var _useStateValue = useStateValue(),
    _useStateValue2 = GeneralFrom_slicedToArray(_useStateValue, 2),
    settingsReducer = _useStateValue2[0].settings,
    dispatch = _useStateValue2[1];
  var settings = settingsReducer.settings;
  var _useState = GeneralFrom_useState(false),
    _useState2 = GeneralFrom_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var _Form$useForm = GeneralFrom_Form.useForm(),
    _Form$useForm2 = GeneralFrom_slicedToArray(_Form$useForm, 1),
    form = _Form$useForm2[0];

  /**
   * On finish method that can handle general settings
   * @param {Object} values
   */
  var onFinish = /*#__PURE__*/function () {
    var _ref = GeneralFrom_asyncToGenerator(/*#__PURE__*/GeneralFrom_regenerator().m(function _callee(values) {
      var _res$data;
      var _values, res;
      return GeneralFrom_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            _values = GeneralFrom_objectSpread(GeneralFrom_objectSpread({}, values), {}, {
              primary_color: settings.primary_color,
              secondary_color: settings.secondary_color
            });
            setLoading(true);
            _context.n = 1;
            return generalSettings({
              method: "PUT",
              data: GeneralFrom_objectSpread({}, _values)
            });
          case 1:
            res = _context.v;
            dispatch({
              type: actions.SET_SETTINGS,
              payload: res === null || res === void 0 || (_res$data = res.data) === null || _res$data === void 0 ? void 0 : _res$data.data
            });
            setLoading(false);
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function onFinish(_x) {
      return _ref.apply(this, arguments);
    };
  }();
  /**
   * On finish faild method that can handle guest create faild
   * @param {Object} values
   */
  var onFinishFailed = function onFinishFailed(errorInfo) {
    GeneralFrom_message.error(errorInfo);
  };
  var postType = [{
    value: 'post',
    label: 'Post'
  }, {
    value: 'page',
    label: 'Page'
  }];
  var contentPosition = [{
    value: 'before_content',
    label: 'Before Content',
    disabled: true
  }, {
    value: 'after_content',
    label: 'After Content'
  }];
  var generalSettingsData = [{
    id: 1,
    title: GeneralFrom_("Author box display on", 'authorsy'),
    subtext: GeneralFrom_("Select type", 'authorsy'),
    inputData: /*#__PURE__*/GeneralFrom_React.createElement(components_SelectInput, {
      options: wp.hooks.applyFilters("postTypeData", postType),
      mode: "multiple",
      key: "visible_author_on",
      colon: false,
      tooltip: GeneralFrom_("Select type which you want to show the author box", "authorsy"),
      name: "visible_author_on",
      placeholder: GeneralFrom_("Select type", "authorsy")
    })
  }, {
    id: 2,
    title: GeneralFrom_("Author box position", 'authorsy'),
    subtext: GeneralFrom_("Select type", 'authorsy'),
    inputData: /*#__PURE__*/GeneralFrom_React.createElement(components_SelectInput, {
      defaultValue: "after_content",
      options: wp.hooks.applyFilters("contentPosition", contentPosition),
      key: "author_position",
      colon: false,
      tooltip: GeneralFrom_("Author Position", "authorsy"),
      name: "author_position",
      placeholder: GeneralFrom_("Select Option", "authorsy")
    })
  }, {
    id: 3,
    title: GeneralFrom_("Enable Multiple & Guest Author", 'authorsy'),
    subtext: GeneralFrom_("Enable multiple & guest option to allow multiple author select on post type", 'authorsy'),
    inputData: /*#__PURE__*/GeneralFrom_React.createElement(GeneralFrom_Form.Item, {
      className: "ea-form-input mb-0",
      name: "enable_multi_author",
      valuePropName: "checked"
    }, /*#__PURE__*/GeneralFrom_React.createElement(GeneralFrom_Switch, null))
  }];
  return /*#__PURE__*/GeneralFrom_React.createElement(GeneralFrom_React.Fragment, null, /*#__PURE__*/GeneralFrom_React.createElement(GeneralFrom_Form, {
    form: form,
    name: "settings",
    className: "ea-settings",
    layout: "horizontal",
    autoComplete: "off",
    onFinish: onFinish,
    onFinishFailed: onFinishFailed,
    initialValues: settings
  }, generalSettingsData === null || generalSettingsData === void 0 ? void 0 : generalSettingsData.map(function (settingItem) {
    return /*#__PURE__*/GeneralFrom_React.createElement(GeneralFrom_Row, {
      gutter: [0, 15],
      className: "general-sitting mb-20",
      key: settingItem === null || settingItem === void 0 ? void 0 : settingItem.id,
      align: "middle"
    }, /*#__PURE__*/GeneralFrom_React.createElement(GeneralFrom_Col, {
      xs: 24,
      md: 16
    }, /*#__PURE__*/GeneralFrom_React.createElement(GeneralFrom_Title, {
      level: 5,
      className: "mb-0"
    }, settingItem === null || settingItem === void 0 ? void 0 : settingItem.title), /*#__PURE__*/GeneralFrom_React.createElement(GeneralFrom_Text, {
      type: "secondary"
    }, settingItem === null || settingItem === void 0 ? void 0 : settingItem.subtext)), /*#__PURE__*/GeneralFrom_React.createElement(GeneralFrom_Col, {
      xs: 24,
      md: 8,
      className: "mb-0"
    }, settingItem === null || settingItem === void 0 ? void 0 : settingItem.inputData));
  }), /*#__PURE__*/GeneralFrom_React.createElement(GeneralFrom_Row, {
    justify: "end"
  }, /*#__PURE__*/GeneralFrom_React.createElement(GeneralFrom_Button, {
    type: "primary",
    htmlType: "submit",
    size: "large",
    loading: loading
  }, GeneralFrom_("Save change", 'authorsy')))));
}
/* harmony default export */ const forms_GeneralFrom = (GeneralFrom);
;// ./assets/src/admin/pages/settings/General.js
function General_typeof(o) { "@babel/helpers - typeof"; return General_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, General_typeof(o); }
function General_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return General_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (General_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, General_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, General_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), General_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", General_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), General_regeneratorDefine2(u), General_regeneratorDefine2(u, o, "Generator"), General_regeneratorDefine2(u, n, function () { return this; }), General_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (General_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function General_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } General_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { General_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, General_regeneratorDefine2(e, r, n, t); }
function General_defineProperty(e, r, t) { return (r = General_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function General_toPropertyKey(t) { var i = General_toPrimitive(t, "string"); return "symbol" == General_typeof(i) ? i : i + ""; }
function General_toPrimitive(t, r) { if ("object" != General_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != General_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function General_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function General_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { General_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { General_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function General_slicedToArray(r, e) { return General_arrayWithHoles(r) || General_iterableToArrayLimit(r, e) || General_unsupportedIterableToArray(r, e) || General_nonIterableRest(); }
function General_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function General_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return General_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? General_arrayLikeToArray(r, a) : void 0; } }
function General_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function General_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function General_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var General_React = window.React;
var General_window$antd = window.antd,
  General_Form = General_window$antd.Form,
  General_message = General_window$antd.message,
  General_Skeleton = General_window$antd.Skeleton,
  General_Typography = General_window$antd.Typography,
  General_Switch = General_window$antd.Switch,
  General_Collapse = General_window$antd.Collapse,
  Card = General_window$antd.Card;
var General_Panel = General_Collapse.Panel;
var Meta = Card.Meta;
var General_ = wp.i18n.__;
var General_useState = General_React.useState,
  General_useEffect = General_React.useEffect;




function General() {
  var _useStateValue = useStateValue(),
    _useStateValue2 = General_slicedToArray(_useStateValue, 2),
    settingsReducer = _useStateValue2[0].settings,
    dispatch = _useStateValue2[1];
  var settings = settingsReducer.settings;
  var _useState = General_useState(false),
    _useState2 = General_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var StatusHandler = /*#__PURE__*/function () {
    var _ref = General_asyncToGenerator(/*#__PURE__*/General_regenerator().m(function _callee(status, checked) {
      var _res$data;
      var res;
      return General_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            setLoading(true);
            _context.n = 1;
            return generalSettings({
              method: "PUT",
              data: General_defineProperty({}, status, checked)
            });
          case 1:
            res = _context.v;
            console.log(res);
            dispatch({
              type: actions.SET_SETTINGS,
              payload: res === null || res === void 0 || (_res$data = res.data) === null || _res$data === void 0 ? void 0 : _res$data.data
            });
            setLoading(false);
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function StatusHandler(_x, _x2) {
      return _ref.apply(this, arguments);
    };
  }();
  if (!settings) {
    return /*#__PURE__*/General_React.createElement(General_Skeleton, {
      active: true
    });
  }
  return /*#__PURE__*/General_React.createElement(General_React.Fragment, null, /*#__PURE__*/General_React.createElement(General_Collapse, {
    className: "authorsy-settings",
    bordered: true,
    ghost: true,
    expandIconPosition: "end",
    activeKey: !!settings["enable_author_box"] ? ["1"] : null
  }, /*#__PURE__*/General_React.createElement(General_Panel, {
    className: "Random_placeholder_to_add_class_via_js",
    id: "general",
    key: "1",
    header: /*#__PURE__*/General_React.createElement(Card, {
      bodyStyle: {
        padding: "0"
      },
      bordered: false,
      onClick: (/*#__PURE__*/function () {
        var _ref2 = General_asyncToGenerator(/*#__PURE__*/General_regenerator().m(function _callee2(e) {
          return General_regenerator().w(function (_context2) {
            while (1) switch (_context2.n) {
              case 0:
                _context2.n = 1;
                return StatusHandler("enable_author_box", !settings["enable_author_box"]);
              case 1:
                return _context2.a(2);
            }
          }, _callee2);
        }));
        return function (_x3) {
          return _ref2.apply(this, arguments);
        };
      }()),
      size: "small",
      style: {
        backgroundColor: "transparent"
      }
    }, /*#__PURE__*/General_React.createElement(Meta, {
      title: General_("Enable Author Box", "authorsy"),
      description: General_("Enable Author box.", "authorsy")
    })),
    extra: /*#__PURE__*/General_React.createElement(General_Switch, {
      onClick: /*#__PURE__*/General_asyncToGenerator(/*#__PURE__*/General_regenerator().m(function _callee3() {
        return General_regenerator().w(function (_context3) {
          while (1) switch (_context3.n) {
            case 0:
              _context3.n = 1;
              return StatusHandler("enable_author_box", !settings["enable_author_box"]);
            case 1:
              return _context3.a(2);
          }
        }, _callee3);
      })),
      checked: settings["enable_author_box"]
    }),
    showArrow: false
  }, /*#__PURE__*/General_React.createElement(forms_GeneralFrom, null))));
}
/* harmony default export */ const settings_General = (General);
;// ./assets/src/admin/pages/settings/Styles.js
function Styles_typeof(o) { "@babel/helpers - typeof"; return Styles_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, Styles_typeof(o); }
function Styles_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return Styles_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (Styles_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, Styles_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, Styles_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), Styles_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", Styles_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), Styles_regeneratorDefine2(u), Styles_regeneratorDefine2(u, o, "Generator"), Styles_regeneratorDefine2(u, n, function () { return this; }), Styles_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (Styles_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function Styles_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } Styles_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { Styles_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, Styles_regeneratorDefine2(e, r, n, t); }
function Styles_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function Styles_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? Styles_ownKeys(Object(t), !0).forEach(function (r) { Styles_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : Styles_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function Styles_defineProperty(e, r, t) { return (r = Styles_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function Styles_toPropertyKey(t) { var i = Styles_toPrimitive(t, "string"); return "symbol" == Styles_typeof(i) ? i : i + ""; }
function Styles_toPrimitive(t, r) { if ("object" != Styles_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != Styles_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function Styles_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function Styles_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { Styles_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { Styles_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function Styles_slicedToArray(r, e) { return Styles_arrayWithHoles(r) || Styles_iterableToArrayLimit(r, e) || Styles_unsupportedIterableToArray(r, e) || Styles_nonIterableRest(); }
function Styles_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function Styles_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return Styles_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? Styles_arrayLikeToArray(r, a) : void 0; } }
function Styles_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function Styles_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function Styles_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var Styles_React = window.React;
var Styles_window$antd = window.antd,
  Styles_Button = Styles_window$antd.Button,
  Styles_Form = Styles_window$antd.Form,
  Styles_message = Styles_window$antd.message,
  Styles_Skeleton = Styles_window$antd.Skeleton,
  Styles_Row = Styles_window$antd.Row,
  Styles_Col = Styles_window$antd.Col,
  Styles_Typography = Styles_window$antd.Typography,
  Styles_Input = Styles_window$antd.Input;
var TextArea = Styles_Input.TextArea;
var Styles_Title = Styles_Typography.Title,
  Styles_Text = Styles_Typography.Text;

var Styles_ = wp.i18n.__;
var Styles_useState = Styles_React.useState,
  Styles_useEffect = Styles_React.useEffect;



function Styles() {
  var _useStateValue = useStateValue(),
    _useStateValue2 = Styles_slicedToArray(_useStateValue, 2),
    settingsReducer = _useStateValue2[0].settings,
    dispatch = _useStateValue2[1];
  var settings = settingsReducer.settings;
  var _useState = Styles_useState(false),
    _useState2 = Styles_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var _Form$useForm = Styles_Form.useForm(),
    _Form$useForm2 = Styles_slicedToArray(_Form$useForm, 1),
    form = _Form$useForm2[0];

  /**
   * On finish method that can handle general settings
   * @param {Object} values
   */
  var onFinish = /*#__PURE__*/function () {
    var _ref = Styles_asyncToGenerator(/*#__PURE__*/Styles_regenerator().m(function _callee(values) {
      var _values, res;
      return Styles_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            _values = Styles_objectSpread(Styles_objectSpread({}, values), {}, {
              primary_color: settings.primary_color,
              secondary_color: settings.secondary_color
            });
            setLoading(true);
            _context.n = 1;
            return generalSettings({
              method: "PUT",
              data: Styles_objectSpread({}, _values)
            });
          case 1:
            res = _context.v;
            setLoading(false);
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function onFinish(_x) {
      return _ref.apply(this, arguments);
    };
  }();
  /**
   * On finish faild method that can handle Author create faild
   * @param {Object} values
   */
  var onFinishFailed = function onFinishFailed(errorInfo) {
    Styles_message.error(errorInfo);
  };
  if (!settings) {
    return /*#__PURE__*/Styles_React.createElement(Styles_Skeleton, {
      active: true
    });
  }
  var generalSettingsData = [{
    id: 1,
    title: Styles_("Set primary color", 'authorsy'),
    subtext: Styles_("Set your primary color", 'authorsy'),
    inputData: /*#__PURE__*/Styles_React.createElement("div", {
      className: "tt-color-setting"
    }, /*#__PURE__*/Styles_React.createElement(ColorPickerSetting, {
      name: "primary_color",
      onColorChange: function onColorChange(key, value) {}
    }))
  }, {
    id: 2,
    title: Styles_("Set secondary color", 'authorsy'),
    subtext: Styles_("Set your secondary color", 'authorsy'),
    inputData: /*#__PURE__*/Styles_React.createElement("div", {
      className: "tt-color-setting"
    }, /*#__PURE__*/Styles_React.createElement(ColorPickerSetting, {
      name: "secondary_color",
      onColorChange: function onColorChange(key, value) {}
    }))
  }];
  return /*#__PURE__*/Styles_React.createElement(Styles_React.Fragment, null, /*#__PURE__*/Styles_React.createElement(Styles_Form, {
    form: form,
    name: "styles-form",
    className: "ea-settings",
    layout: "horizontal",
    autoComplete: "off",
    onFinish: onFinish,
    onFinishFailed: onFinishFailed,
    initialValues: settings
  }, generalSettingsData === null || generalSettingsData === void 0 ? void 0 : generalSettingsData.map(function (settingItem) {
    return /*#__PURE__*/Styles_React.createElement(Styles_Row, {
      gutter: [0, 15],
      className: "general-sitting mb-20",
      key: settingItem === null || settingItem === void 0 ? void 0 : settingItem.id,
      align: "middle"
    }, /*#__PURE__*/Styles_React.createElement(Styles_Col, {
      xs: 24,
      md: 14
    }, /*#__PURE__*/Styles_React.createElement(Styles_Title, {
      level: 5,
      className: "mb-0"
    }, settingItem === null || settingItem === void 0 ? void 0 : settingItem.title), /*#__PURE__*/Styles_React.createElement(Styles_Text, {
      type: "secondary"
    }, settingItem === null || settingItem === void 0 ? void 0 : settingItem.subtext)), /*#__PURE__*/Styles_React.createElement(Styles_Col, {
      xs: 24,
      md: 10,
      className: "mb-0"
    }, settingItem === null || settingItem === void 0 ? void 0 : settingItem.inputData));
  }), /*#__PURE__*/Styles_React.createElement(Styles_Form.Item, {
    className: "ea-form-input ea-custom_css mb-40",
    name: "ea_custom_css",
    label: Styles_("Custom CSS", 'authorsy'),
    extra: Styles_("Please paste appropriate css code snippets to the given area.", 'authorsy')
  }, /*#__PURE__*/Styles_React.createElement(TextArea, {
    placeholder: Styles_("Please paste appropriate css code snippets to the given area.", "authorsy"),
    rows: 10
  })), /*#__PURE__*/Styles_React.createElement(Styles_Row, {
    justify: "end"
  }, /*#__PURE__*/Styles_React.createElement(Styles_Button, {
    type: "primary",
    htmlType: "submit",
    size: "large",
    loading: loading
  }, Styles_("Save change", 'authorsy')))));
}
/* harmony default export */ const settings_Styles = (Styles);
;// ./assets/src/admin/pages/settings/forms/AuthorHoverFrom.js
function AuthorHoverFrom_typeof(o) { "@babel/helpers - typeof"; return AuthorHoverFrom_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, AuthorHoverFrom_typeof(o); }
function AuthorHoverFrom_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return AuthorHoverFrom_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (AuthorHoverFrom_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, AuthorHoverFrom_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, AuthorHoverFrom_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), AuthorHoverFrom_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", AuthorHoverFrom_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), AuthorHoverFrom_regeneratorDefine2(u), AuthorHoverFrom_regeneratorDefine2(u, o, "Generator"), AuthorHoverFrom_regeneratorDefine2(u, n, function () { return this; }), AuthorHoverFrom_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (AuthorHoverFrom_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function AuthorHoverFrom_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } AuthorHoverFrom_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { AuthorHoverFrom_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, AuthorHoverFrom_regeneratorDefine2(e, r, n, t); }
function AuthorHoverFrom_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function AuthorHoverFrom_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? AuthorHoverFrom_ownKeys(Object(t), !0).forEach(function (r) { AuthorHoverFrom_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : AuthorHoverFrom_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function AuthorHoverFrom_defineProperty(e, r, t) { return (r = AuthorHoverFrom_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function AuthorHoverFrom_toPropertyKey(t) { var i = AuthorHoverFrom_toPrimitive(t, "string"); return "symbol" == AuthorHoverFrom_typeof(i) ? i : i + ""; }
function AuthorHoverFrom_toPrimitive(t, r) { if ("object" != AuthorHoverFrom_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != AuthorHoverFrom_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function AuthorHoverFrom_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function AuthorHoverFrom_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { AuthorHoverFrom_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { AuthorHoverFrom_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function AuthorHoverFrom_slicedToArray(r, e) { return AuthorHoverFrom_arrayWithHoles(r) || AuthorHoverFrom_iterableToArrayLimit(r, e) || AuthorHoverFrom_unsupportedIterableToArray(r, e) || AuthorHoverFrom_nonIterableRest(); }
function AuthorHoverFrom_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function AuthorHoverFrom_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return AuthorHoverFrom_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? AuthorHoverFrom_arrayLikeToArray(r, a) : void 0; } }
function AuthorHoverFrom_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function AuthorHoverFrom_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function AuthorHoverFrom_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var AuthorHoverFrom_React = window.React;
var AuthorHoverFrom_window$antd = window.antd,
  AuthorHoverFrom_Button = AuthorHoverFrom_window$antd.Button,
  AuthorHoverFrom_Form = AuthorHoverFrom_window$antd.Form,
  AuthorHoverFrom_message = AuthorHoverFrom_window$antd.message,
  AuthorHoverFrom_Skeleton = AuthorHoverFrom_window$antd.Skeleton,
  AuthorHoverFrom_Row = AuthorHoverFrom_window$antd.Row,
  AuthorHoverFrom_Col = AuthorHoverFrom_window$antd.Col,
  AuthorHoverFrom_Typography = AuthorHoverFrom_window$antd.Typography;
var AuthorHoverFrom_Title = AuthorHoverFrom_Typography.Title,
  AuthorHoverFrom_Text = AuthorHoverFrom_Typography.Text;
var AuthorHoverFrom_ = wp.i18n.__;
var AuthorHoverFrom_useState = AuthorHoverFrom_React.useState,
  AuthorHoverFrom_useEffect = AuthorHoverFrom_React.useEffect;




function AuthorHoverFrom() {
  var _useStateValue = useStateValue(),
    _useStateValue2 = AuthorHoverFrom_slicedToArray(_useStateValue, 2),
    settingsReducer = _useStateValue2[0].settings,
    dispatch = _useStateValue2[1];
  var settings = settingsReducer.settings;
  var _useState = AuthorHoverFrom_useState(false),
    _useState2 = AuthorHoverFrom_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var _Form$useForm = AuthorHoverFrom_Form.useForm(),
    _Form$useForm2 = AuthorHoverFrom_slicedToArray(_Form$useForm, 1),
    form = _Form$useForm2[0];

  /**
   * On finish method that can handle general settings
   * @param {Object} values
   */
  var onFinish = /*#__PURE__*/function () {
    var _ref = AuthorHoverFrom_asyncToGenerator(/*#__PURE__*/AuthorHoverFrom_regenerator().m(function _callee(values) {
      var _res$data;
      var _values, res;
      return AuthorHoverFrom_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            _values = AuthorHoverFrom_objectSpread(AuthorHoverFrom_objectSpread({}, values), {}, {
              primary_color: settings.primary_color,
              secondary_color: settings.secondary_color
            });
            setLoading(true);
            _context.n = 1;
            return generalSettings({
              method: "PUT",
              data: AuthorHoverFrom_objectSpread({}, _values)
            });
          case 1:
            res = _context.v;
            dispatch({
              type: actions.SET_SETTINGS,
              payload: res === null || res === void 0 || (_res$data = res.data) === null || _res$data === void 0 ? void 0 : _res$data.data
            });
            setLoading(false);
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function onFinish(_x) {
      return _ref.apply(this, arguments);
    };
  }();

  /**
   * On finish faild method that can handle guest create faild
   * @param {Object} values
   */
  var onFinishFailed = function onFinishFailed(errorInfo) {
    AuthorHoverFrom_message.error(errorInfo);
  };
  var generalSettingsData = [{
    id: 1,
    title: "",
    subtext: AuthorHoverFrom_("If the author's box doesn't appear after enabling the hover option, consider adding the author's class name, as some themes may display the author's name in a custom format.", 'authorsy-pro'),
    inputData: /*#__PURE__*/AuthorHoverFrom_React.createElement(components_TextInput, {
      name: "author_on_hover_className",
      placeholder: AuthorHoverFrom_("e.g .author-on-hover", "authorsy")
    })
  }];
  var data = wp.hooks.applyFilters("authorOnHoverData", generalSettingsData);
  return /*#__PURE__*/AuthorHoverFrom_React.createElement(AuthorHoverFrom_React.Fragment, null, /*#__PURE__*/AuthorHoverFrom_React.createElement(AuthorHoverFrom_Form, {
    form: form,
    name: "settings",
    className: "ea-settings",
    layout: "horizontal",
    autoComplete: "off",
    onFinish: onFinish,
    onFinishFailed: onFinishFailed,
    initialValues: settings
  }, data === null || data === void 0 ? void 0 : data.map(function (settingItem) {
    return /*#__PURE__*/AuthorHoverFrom_React.createElement(AuthorHoverFrom_Row, {
      gutter: [0, 15],
      className: "general-sitting mb-20",
      key: settingItem === null || settingItem === void 0 ? void 0 : settingItem.id,
      align: "middle"
    }, /*#__PURE__*/AuthorHoverFrom_React.createElement(AuthorHoverFrom_Col, {
      xs: 24,
      md: 16
    }, /*#__PURE__*/AuthorHoverFrom_React.createElement(AuthorHoverFrom_Title, {
      level: 5,
      className: "mb-0"
    }, settingItem === null || settingItem === void 0 ? void 0 : settingItem.title), /*#__PURE__*/AuthorHoverFrom_React.createElement(AuthorHoverFrom_Text, {
      type: "secondary"
    }, settingItem === null || settingItem === void 0 ? void 0 : settingItem.subtext)), /*#__PURE__*/AuthorHoverFrom_React.createElement(AuthorHoverFrom_Col, {
      xs: 24,
      md: 8,
      className: "mb-0"
    }, settingItem === null || settingItem === void 0 ? void 0 : settingItem.inputData));
  }), /*#__PURE__*/AuthorHoverFrom_React.createElement(AuthorHoverFrom_Row, {
    justify: "end"
  }, /*#__PURE__*/AuthorHoverFrom_React.createElement(AuthorHoverFrom_Button, {
    type: "primary",
    htmlType: "submit",
    size: "large",
    loading: loading
  }, AuthorHoverFrom_("Save change", 'authorsy')))));
}
/* harmony default export */ const forms_AuthorHoverFrom = (AuthorHoverFrom);
;// ./assets/src/admin/pages/settings/AuthorOnHover.js
function AuthorOnHover_typeof(o) { "@babel/helpers - typeof"; return AuthorOnHover_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, AuthorOnHover_typeof(o); }
function AuthorOnHover_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return AuthorOnHover_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (AuthorOnHover_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, AuthorOnHover_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, AuthorOnHover_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), AuthorOnHover_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", AuthorOnHover_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), AuthorOnHover_regeneratorDefine2(u), AuthorOnHover_regeneratorDefine2(u, o, "Generator"), AuthorOnHover_regeneratorDefine2(u, n, function () { return this; }), AuthorOnHover_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (AuthorOnHover_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function AuthorOnHover_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } AuthorOnHover_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { AuthorOnHover_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, AuthorOnHover_regeneratorDefine2(e, r, n, t); }
function AuthorOnHover_defineProperty(e, r, t) { return (r = AuthorOnHover_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function AuthorOnHover_toPropertyKey(t) { var i = AuthorOnHover_toPrimitive(t, "string"); return "symbol" == AuthorOnHover_typeof(i) ? i : i + ""; }
function AuthorOnHover_toPrimitive(t, r) { if ("object" != AuthorOnHover_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != AuthorOnHover_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function AuthorOnHover_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function AuthorOnHover_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { AuthorOnHover_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { AuthorOnHover_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function AuthorOnHover_slicedToArray(r, e) { return AuthorOnHover_arrayWithHoles(r) || AuthorOnHover_iterableToArrayLimit(r, e) || AuthorOnHover_unsupportedIterableToArray(r, e) || AuthorOnHover_nonIterableRest(); }
function AuthorOnHover_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function AuthorOnHover_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return AuthorOnHover_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? AuthorOnHover_arrayLikeToArray(r, a) : void 0; } }
function AuthorOnHover_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function AuthorOnHover_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function AuthorOnHover_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var AuthorOnHover_React = window.React;
var AuthorOnHover_window$antd = window.antd,
  AuthorOnHover_Skeleton = AuthorOnHover_window$antd.Skeleton,
  AuthorOnHover_Switch = AuthorOnHover_window$antd.Switch,
  AuthorOnHover_Card = AuthorOnHover_window$antd.Card,
  AuthorOnHover_Collapse = AuthorOnHover_window$antd.Collapse;
var AuthorOnHover_Panel = AuthorOnHover_Collapse.Panel;
var AuthorOnHover_Meta = AuthorOnHover_Card.Meta;
var AuthorOnHover_ = wp.i18n.__;
var AuthorOnHover_useState = AuthorOnHover_React.useState,
  AuthorOnHover_useEffect = AuthorOnHover_React.useEffect;





function AuthorOnHover() {
  var _window2, _window3;
  var _useStateValue = useStateValue(),
    _useStateValue2 = AuthorOnHover_slicedToArray(_useStateValue, 2),
    settingsReducer = _useStateValue2[0].settings,
    dispatch = _useStateValue2[1];
  var settings = settingsReducer.settings;
  var _useState = AuthorOnHover_useState(false),
    _useState2 = AuthorOnHover_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var StatusHandler = /*#__PURE__*/function () {
    var _ref = AuthorOnHover_asyncToGenerator(/*#__PURE__*/AuthorOnHover_regenerator().m(function _callee(status, checked) {
      var _res$data;
      var res;
      return AuthorOnHover_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            setLoading(true);
            _context.n = 1;
            return generalSettings({
              method: "PUT",
              data: AuthorOnHover_defineProperty({}, status, checked)
            });
          case 1:
            res = _context.v;
            dispatch({
              type: actions.SET_SETTINGS,
              payload: res === null || res === void 0 || (_res$data = res.data) === null || _res$data === void 0 ? void 0 : _res$data.data
            });
            setLoading(false);
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function StatusHandler(_x, _x2) {
      return _ref.apply(this, arguments);
    };
  }();
  if (!settings) {
    return /*#__PURE__*/AuthorOnHover_React.createElement(AuthorOnHover_Skeleton, {
      active: true
    });
  }
  return /*#__PURE__*/AuthorOnHover_React.createElement(AuthorOnHover_React.Fragment, null, /*#__PURE__*/AuthorOnHover_React.createElement(AuthorOnHover_Collapse, {
    className: "authorsy-settings",
    bordered: true,
    ghost: true,
    expandIconPosition: "end",
    activeKey: !!settings["enable_author_on_hover"] ? ["1"] : null
  }, /*#__PURE__*/AuthorOnHover_React.createElement(AuthorOnHover_Panel, {
    className: "Random_placeholder_to_add_class_via_js",
    id: "author-hover",
    key: "1",
    header: /*#__PURE__*/AuthorOnHover_React.createElement(AuthorOnHover_Card, {
      bodyStyle: {
        padding: "0"
      },
      bordered: false,
      onClick: (/*#__PURE__*/function () {
        var _ref2 = AuthorOnHover_asyncToGenerator(/*#__PURE__*/AuthorOnHover_regenerator().m(function _callee2(e) {
          var _window;
          var _t;
          return AuthorOnHover_regenerator().w(function (_context2) {
            while (1) switch (_context2.n) {
              case 0:
                _t = (_window = window) === null || _window === void 0 || (_window = _window.authorsy) === null || _window === void 0 ? void 0 : _window.isPro;
                if (!_t) {
                  _context2.n = 1;
                  break;
                }
                _context2.n = 1;
                return StatusHandler("enable_author_on_hover", !settings["enable_author_on_hover"]);
              case 1:
                return _context2.a(2);
            }
          }, _callee2);
        }));
        return function (_x3) {
          return _ref2.apply(this, arguments);
        };
      }()),
      size: "small",
      style: {
        backgroundColor: "transparent"
      }
    }, /*#__PURE__*/AuthorOnHover_React.createElement(AuthorOnHover_Meta, {
      title: AuthorOnHover_("Enable Author on Hover", "authorsy"),
      description: AuthorOnHover_("Enable Author on Hover in single page.", "authorsy")
    })),
    extra: (_window2 = window) !== null && _window2 !== void 0 && (_window2 = _window2.authorsy) !== null && _window2 !== void 0 && _window2.isPro ? /*#__PURE__*/AuthorOnHover_React.createElement(AuthorOnHover_Switch, {
      onClick: /*#__PURE__*/AuthorOnHover_asyncToGenerator(/*#__PURE__*/AuthorOnHover_regenerator().m(function _callee3() {
        return AuthorOnHover_regenerator().w(function (_context3) {
          while (1) switch (_context3.n) {
            case 0:
              _context3.n = 1;
              return StatusHandler("enable_author_on_hover", !settings["enable_author_on_hover"]);
            case 1:
              return _context3.a(2);
          }
        }, _callee3);
      })),
      checked: settings["enable_author_on_hover"]
    }) : /*#__PURE__*/AuthorOnHover_React.createElement(components_GoProButton, null),
    showArrow: false
  }, ((_window3 = window) === null || _window3 === void 0 || (_window3 = _window3.authorsy) === null || _window3 === void 0 ? void 0 : _window3.isPro) && /*#__PURE__*/AuthorOnHover_React.createElement(forms_AuthorHoverFrom, null))));
}
/* harmony default export */ const settings_AuthorOnHover = (AuthorOnHover);
;// ./assets/src/admin/components/CustomSelectIcon.js
var CustomSelectIcon_excluded = ["className", "name", "label", "required", "rules", "labelCol", "wrapperCol", "labelAlign", "colon", "tooltip", "initialValue", "onChange", "placeholder"];
function CustomSelectIcon_objectWithoutProperties(e, t) { if (null == e) return {}; var o, r, i = CustomSelectIcon_objectWithoutPropertiesLoose(e, t); if (Object.getOwnPropertySymbols) { var n = Object.getOwnPropertySymbols(e); for (r = 0; r < n.length; r++) o = n[r], -1 === t.indexOf(o) && {}.propertyIsEnumerable.call(e, o) && (i[o] = e[o]); } return i; }
function CustomSelectIcon_objectWithoutPropertiesLoose(r, e) { if (null == r) return {}; var t = {}; for (var n in r) if ({}.hasOwnProperty.call(r, n)) { if (-1 !== e.indexOf(n)) continue; t[n] = r[n]; } return t; }
var CustomSelectIcon_window$antd = window.antd,
  CustomSelectIcon_Select = CustomSelectIcon_window$antd.Select,
  CustomSelectIcon_Form = CustomSelectIcon_window$antd.Form;
function CustomSelectIcon(_ref) {
  var _props$options;
  var _ref$className = _ref.className,
    className = _ref$className === void 0 ? "" : _ref$className,
    name = _ref.name,
    _ref$label = _ref.label,
    label = _ref$label === void 0 ? "" : _ref$label,
    _ref$required = _ref.required,
    required = _ref$required === void 0 ? false : _ref$required,
    _ref$rules = _ref.rules,
    rules = _ref$rules === void 0 ? [] : _ref$rules,
    _ref$labelCol = _ref.labelCol,
    labelCol = _ref$labelCol === void 0 ? {} : _ref$labelCol,
    _ref$wrapperCol = _ref.wrapperCol,
    wrapperCol = _ref$wrapperCol === void 0 ? {} : _ref$wrapperCol,
    _ref$labelAlign = _ref.labelAlign,
    labelAlign = _ref$labelAlign === void 0 ? "" : _ref$labelAlign,
    _ref$colon = _ref.colon,
    colon = _ref$colon === void 0 ? "" : _ref$colon,
    _ref$tooltip = _ref.tooltip,
    tooltip = _ref$tooltip === void 0 ? "" : _ref$tooltip,
    initialValue = _ref.initialValue,
    onChange = _ref.onChange,
    placeholder = _ref.placeholder,
    props = CustomSelectIcon_objectWithoutProperties(_ref, CustomSelectIcon_excluded);
  return /*#__PURE__*/React.createElement(CustomSelectIcon_Form.Item, {
    className: "ea-input ".concat(className),
    label: label,
    labelCol: labelCol,
    wrapperCol: wrapperCol,
    name: name,
    colon: colon,
    labelAlign: labelAlign,
    rules: rules,
    tooltip: tooltip,
    initialValue: initialValue
  }, /*#__PURE__*/React.createElement(CustomSelectIcon_Select, {
    placeholder: placeholder,
    showSearch: true,
    popupClassName: "ea-social-icon",
    size: "large",
    onChange: onChange
  }, props === null || props === void 0 || (_props$options = props.options) === null || _props$options === void 0 ? void 0 : _props$options.map(function (option, i) {
    return /*#__PURE__*/React.createElement(Option, {
      key: "props.key-".concat(i),
      value: option.value
    }, /*#__PURE__*/React.createElement("i", {
      className: "ea ".concat(option.value)
    }, " "));
  })));
}
/* harmony default export */ const components_CustomSelectIcon = (CustomSelectIcon);
;// ./assets/src/admin/pages/settings/forms/LikeDislikeForm.js
function LikeDislikeForm_typeof(o) { "@babel/helpers - typeof"; return LikeDislikeForm_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, LikeDislikeForm_typeof(o); }
function LikeDislikeForm_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return LikeDislikeForm_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (LikeDislikeForm_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, LikeDislikeForm_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, LikeDislikeForm_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), LikeDislikeForm_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", LikeDislikeForm_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), LikeDislikeForm_regeneratorDefine2(u), LikeDislikeForm_regeneratorDefine2(u, o, "Generator"), LikeDislikeForm_regeneratorDefine2(u, n, function () { return this; }), LikeDislikeForm_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (LikeDislikeForm_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function LikeDislikeForm_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } LikeDislikeForm_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { LikeDislikeForm_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, LikeDislikeForm_regeneratorDefine2(e, r, n, t); }
function LikeDislikeForm_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function LikeDislikeForm_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? LikeDislikeForm_ownKeys(Object(t), !0).forEach(function (r) { LikeDislikeForm_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : LikeDislikeForm_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function LikeDislikeForm_defineProperty(e, r, t) { return (r = LikeDislikeForm_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function LikeDislikeForm_toPropertyKey(t) { var i = LikeDislikeForm_toPrimitive(t, "string"); return "symbol" == LikeDislikeForm_typeof(i) ? i : i + ""; }
function LikeDislikeForm_toPrimitive(t, r) { if ("object" != LikeDislikeForm_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != LikeDislikeForm_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function LikeDislikeForm_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function LikeDislikeForm_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { LikeDislikeForm_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { LikeDislikeForm_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function LikeDislikeForm_slicedToArray(r, e) { return LikeDislikeForm_arrayWithHoles(r) || LikeDislikeForm_iterableToArrayLimit(r, e) || LikeDislikeForm_unsupportedIterableToArray(r, e) || LikeDislikeForm_nonIterableRest(); }
function LikeDislikeForm_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function LikeDislikeForm_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return LikeDislikeForm_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? LikeDislikeForm_arrayLikeToArray(r, a) : void 0; } }
function LikeDislikeForm_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function LikeDislikeForm_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function LikeDislikeForm_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var LikeDislikeForm_React = window.React;
var LikeDislikeForm_window$antd = window.antd,
  LikeDislikeForm_Button = LikeDislikeForm_window$antd.Button,
  LikeDislikeForm_Form = LikeDislikeForm_window$antd.Form,
  LikeDislikeForm_message = LikeDislikeForm_window$antd.message,
  LikeDislikeForm_Switch = LikeDislikeForm_window$antd.Switch,
  LikeDislikeForm_Row = LikeDislikeForm_window$antd.Row,
  LikeDislikeForm_Col = LikeDislikeForm_window$antd.Col,
  LikeDislikeForm_Typography = LikeDislikeForm_window$antd.Typography;
var LikeDislikeForm_Title = LikeDislikeForm_Typography.Title,
  LikeDislikeForm_Text = LikeDislikeForm_Typography.Text;

var LikeDislikeForm_ = wp.i18n.__;
var LikeDislikeForm_useState = LikeDislikeForm_React.useState,
  LikeDislikeForm_useEffect = LikeDislikeForm_React.useEffect;






function LikeDislikeForm() {
  var _useStateValue = useStateValue(),
    _useStateValue2 = LikeDislikeForm_slicedToArray(_useStateValue, 2),
    settingsReducer = _useStateValue2[0].settings,
    dispatch = _useStateValue2[1];
  var settings = settingsReducer.settings;
  var _useState = LikeDislikeForm_useState(false),
    _useState2 = LikeDislikeForm_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var _Form$useForm = LikeDislikeForm_Form.useForm(),
    _Form$useForm2 = LikeDislikeForm_slicedToArray(_Form$useForm, 1),
    form = _Form$useForm2[0];

  /**
   * On finish method that can handle general settings
   * @param {Object} values
   */
  var onFinish = /*#__PURE__*/function () {
    var _ref = LikeDislikeForm_asyncToGenerator(/*#__PURE__*/LikeDislikeForm_regenerator().m(function _callee(values) {
      var _res$data;
      var _values, res;
      return LikeDislikeForm_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            _values = LikeDislikeForm_objectSpread(LikeDislikeForm_objectSpread({}, values), {}, {
              primary_color: settings.primary_color,
              secondary_color: settings.secondary_color
            });
            setLoading(true);
            _context.n = 1;
            return generalSettings({
              method: "PUT",
              data: LikeDislikeForm_objectSpread({}, _values)
            });
          case 1:
            res = _context.v;
            dispatch({
              type: actions.SET_SETTINGS,
              payload: res === null || res === void 0 || (_res$data = res.data) === null || _res$data === void 0 ? void 0 : _res$data.data
            });
            setLoading(false);
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function onFinish(_x) {
      return _ref.apply(this, arguments);
    };
  }();
  /**
   * On finish faild method that can handle guest create faild
   * @param {Object} values
   */
  var onFinishFailed = function onFinishFailed(errorInfo) {
    LikeDislikeForm_message.error(errorInfo);
  };
  var postType = [{
    value: 'post',
    label: 'Post'
  }, {
    value: 'page',
    label: 'Page'
  }];
  var hideFields = [{
    value: 'authorsy_likes',
    label: 'Like'
  }, {
    value: 'authorsy_dislikes',
    label: 'Dislike'
  }, {
    value: 'authorsy_loves',
    label: 'Loves'
  }, {
    value: 'authorsy_angry',
    label: 'Angry'
  }];
  var contentPosition = [{
    value: 'before_content',
    label: 'Before Content',
    disabled: true
  }, {
    value: 'after_content',
    label: 'After Content'
  }];
  var likesRestriction = [{
    value: 'no_restriction',
    label: 'No Restriction'
  }, {
    value: 'cookie_restriction',
    label: 'Cookie Restriction'
  }, {
    value: 'ip_restriction',
    label: 'IP Restriction',
    disabled: true
  }, {
    value: 'logged_in_user',
    label: 'Logged In User',
    disabled: true
  }];
  var filterOption = function filterOption(input, option) {
    var _option$label;
    return ((_option$label = option === null || option === void 0 ? void 0 : option.label) !== null && _option$label !== void 0 ? _option$label : '').toLowerCase().includes(input.toLowerCase());
  };
  var generalSettingsData = [{
    id: 1,
    title: LikeDislikeForm_("Display on", 'authorsy'),
    subtext: LikeDislikeForm_("Select post type which you want to show the likes and dislikes", 'authorsy'),
    inputData: /*#__PURE__*/LikeDislikeForm_React.createElement(components_SelectInput
    // defaultValue="post"
    , {
      options: wp.hooks.applyFilters("postTypeData", postType),
      mode: "multiple",
      key: "visible_likes_box_on",
      colon: false,
      tooltip: LikeDislikeForm_("Select type which you want to show the likes and dislikes", "authorsy"),
      name: "visible_likes_box_on",
      placeholder: LikeDislikeForm_("Select type", "authorsy")
    })
  }, {
    id: 2,
    title: LikeDislikeForm_("Position", 'authorsy'),
    subtext: LikeDislikeForm_("Select postion where you want to show the likes and dislikes", 'authorsy'),
    inputData: /*#__PURE__*/LikeDislikeForm_React.createElement(components_SelectInput, {
      defaultValue: "after_content",
      options: wp.hooks.applyFilters("contentPosition", contentPosition),
      key: "likes_box_position",
      colon: false,
      tooltip: LikeDislikeForm_("Likes and Dislikes Position", "authorsy"),
      name: "likes_box_position",
      placeholder: LikeDislikeForm_("Select Option", "authorsy")
    })
  }, {
    id: 3,
    title: LikeDislikeForm_("Restriction", 'authorsy'),
    subtext: LikeDislikeForm_("Select restriction which type of user can like and dislike", 'authorsy'),
    inputData: /*#__PURE__*/LikeDislikeForm_React.createElement(components_SelectInput, {
      defaultValue: "no_restriction",
      options: wp.hooks.applyFilters("likesDislikeRestriction", likesRestriction),
      key: "likes_dislike_restriction",
      colon: false,
      tooltip: LikeDislikeForm_("Likes and Dislikes Restriction", "authorsy"),
      name: "likes_dislike_restriction",
      placeholder: LikeDislikeForm_("Select Option", "authorsy")
    })
  }, {
    id: 4,
    title: LikeDislikeForm_("Enable Social Share If Positive Vote", 'authorsy'),
    subtext: LikeDislikeForm_("Enable social share if positive vote for like and love reaction ", 'authorsy'),
    inputData: /*#__PURE__*/LikeDislikeForm_React.createElement(LikeDislikeForm_Form.Item, {
      className: "ea-form-input mb-0",
      name: "enable_social_share",
      valuePropName: "checked"
    }, wp.hooks.applyFilters("enableSocialShare", /*#__PURE__*/LikeDislikeForm_React.createElement(components_GoProButton, null)))
  }, {
    id: 4,
    title: LikeDislikeForm_("Enable Feedback From If Nagative Vote", 'authorsy'),
    subtext: LikeDislikeForm_("Enable feedback form if nagative vote for dislike and Angry reaction ", 'authorsy'),
    inputData: /*#__PURE__*/LikeDislikeForm_React.createElement(LikeDislikeForm_Form.Item, {
      className: "ea-form-input mb-0",
      name: "enable_feedback_form",
      valuePropName: "checked"
    }, wp.hooks.applyFilters("enableSocialShare", /*#__PURE__*/LikeDislikeForm_React.createElement(components_GoProButton, null)))
  }];
  return /*#__PURE__*/LikeDislikeForm_React.createElement(LikeDislikeForm_React.Fragment, null, /*#__PURE__*/LikeDislikeForm_React.createElement(LikeDislikeForm_Form, {
    form: form,
    name: "settings",
    className: "ea-settings",
    layout: "horizontal",
    autoComplete: "off",
    onFinish: onFinish,
    onFinishFailed: onFinishFailed,
    initialValues: settings
  }, generalSettingsData === null || generalSettingsData === void 0 ? void 0 : generalSettingsData.map(function (settingItem) {
    return /*#__PURE__*/LikeDislikeForm_React.createElement(LikeDislikeForm_Row, {
      gutter: [0, 20],
      className: "general-sitting mb-20",
      key: settingItem === null || settingItem === void 0 ? void 0 : settingItem.id,
      align: "middle"
    }, /*#__PURE__*/LikeDislikeForm_React.createElement(LikeDislikeForm_Col, {
      xs: 24,
      md: 16
    }, /*#__PURE__*/LikeDislikeForm_React.createElement(LikeDislikeForm_Title, {
      level: 5,
      className: "mb-0"
    }, settingItem === null || settingItem === void 0 ? void 0 : settingItem.title), /*#__PURE__*/LikeDislikeForm_React.createElement(LikeDislikeForm_Text, {
      type: "secondary",
      style: {
        marginRight: "10px"
      }
    }, settingItem === null || settingItem === void 0 ? void 0 : settingItem.subtext)), /*#__PURE__*/LikeDislikeForm_React.createElement(LikeDislikeForm_Col, {
      xs: 24,
      md: 8,
      className: "mb-0"
    }, settingItem === null || settingItem === void 0 ? void 0 : settingItem.inputData));
  }), /*#__PURE__*/LikeDislikeForm_React.createElement(LikeDislikeForm_Row, {
    justify: "end"
  }, /*#__PURE__*/LikeDislikeForm_React.createElement(LikeDislikeForm_Button, {
    type: "primary",
    htmlType: "submit",
    size: "large",
    loading: loading
  }, LikeDislikeForm_("Save change", 'authorsy')))));
}
/* harmony default export */ const forms_LikeDislikeForm = (LikeDislikeForm);
;// ./assets/src/admin/pages/settings/LikesDislikes.js
function LikesDislikes_typeof(o) { "@babel/helpers - typeof"; return LikesDislikes_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, LikesDislikes_typeof(o); }
function LikesDislikes_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return LikesDislikes_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (LikesDislikes_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, LikesDislikes_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, LikesDislikes_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), LikesDislikes_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", LikesDislikes_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), LikesDislikes_regeneratorDefine2(u), LikesDislikes_regeneratorDefine2(u, o, "Generator"), LikesDislikes_regeneratorDefine2(u, n, function () { return this; }), LikesDislikes_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (LikesDislikes_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function LikesDislikes_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } LikesDislikes_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { LikesDislikes_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, LikesDislikes_regeneratorDefine2(e, r, n, t); }
function LikesDislikes_defineProperty(e, r, t) { return (r = LikesDislikes_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function LikesDislikes_toPropertyKey(t) { var i = LikesDislikes_toPrimitive(t, "string"); return "symbol" == LikesDislikes_typeof(i) ? i : i + ""; }
function LikesDislikes_toPrimitive(t, r) { if ("object" != LikesDislikes_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != LikesDislikes_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function LikesDislikes_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function LikesDislikes_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { LikesDislikes_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { LikesDislikes_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function LikesDislikes_slicedToArray(r, e) { return LikesDislikes_arrayWithHoles(r) || LikesDislikes_iterableToArrayLimit(r, e) || LikesDislikes_unsupportedIterableToArray(r, e) || LikesDislikes_nonIterableRest(); }
function LikesDislikes_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function LikesDislikes_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return LikesDislikes_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? LikesDislikes_arrayLikeToArray(r, a) : void 0; } }
function LikesDislikes_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function LikesDislikes_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function LikesDislikes_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var LikesDislikes_React = window.React;
var LikesDislikes_window$antd = window.antd,
  LikesDislikes_Form = LikesDislikes_window$antd.Form,
  LikesDislikes_Skeleton = LikesDislikes_window$antd.Skeleton,
  LikesDislikes_Switch = LikesDislikes_window$antd.Switch,
  LikesDislikes_Collapse = LikesDislikes_window$antd.Collapse,
  LikesDislikes_Card = LikesDislikes_window$antd.Card;
var LikesDislikes_Panel = LikesDislikes_Collapse.Panel;
var LikesDislikes_Meta = LikesDislikes_Card.Meta;
var LikesDislikes_ = wp.i18n.__;
var LikesDislikes_useState = LikesDislikes_React.useState,
  LikesDislikes_useEffect = LikesDislikes_React.useEffect;





function LikesDislikes() {
  var _useStateValue = useStateValue(),
    _useStateValue2 = LikesDislikes_slicedToArray(_useStateValue, 2),
    settingsReducer = _useStateValue2[0].settings,
    dispatch = _useStateValue2[1];
  var settings = settingsReducer.settings;
  var _useState = LikesDislikes_useState(false),
    _useState2 = LikesDislikes_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var _Form$useForm = LikesDislikes_Form.useForm(),
    _Form$useForm2 = LikesDislikes_slicedToArray(_Form$useForm, 1),
    form = _Form$useForm2[0];
  var StatusHandler = /*#__PURE__*/function () {
    var _ref = LikesDislikes_asyncToGenerator(/*#__PURE__*/LikesDislikes_regenerator().m(function _callee(status, checked) {
      var _res$data;
      var res;
      return LikesDislikes_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            setLoading(true);
            _context.n = 1;
            return generalSettings({
              method: "PUT",
              data: LikesDislikes_defineProperty({}, status, checked)
            });
          case 1:
            res = _context.v;
            dispatch({
              type: actions.SET_SETTINGS,
              payload: res === null || res === void 0 || (_res$data = res.data) === null || _res$data === void 0 ? void 0 : _res$data.data
            });
            setLoading(false);
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function StatusHandler(_x, _x2) {
      return _ref.apply(this, arguments);
    };
  }();
  if (!settings) {
    return /*#__PURE__*/LikesDislikes_React.createElement(LikesDislikes_Skeleton, {
      active: true
    });
  }
  return /*#__PURE__*/LikesDislikes_React.createElement(LikesDislikes_React.Fragment, null, /*#__PURE__*/LikesDislikes_React.createElement(LikesDislikes_Collapse, {
    className: "authorsy-settings",
    bordered: true,
    ghost: true,
    expandIconPosition: "end",
    activeKey: !!settings["enable_like_dislikes"] ? ["1"] : null
  }, /*#__PURE__*/LikesDislikes_React.createElement(LikesDislikes_Panel, {
    className: "Random_placeholder_to_add_class_via_js",
    id: "likeDislike",
    key: "1",
    header: /*#__PURE__*/LikesDislikes_React.createElement(LikesDislikes_Card, {
      bodyStyle: {
        padding: "0"
      },
      bordered: false,
      onClick: (/*#__PURE__*/function () {
        var _ref2 = LikesDislikes_asyncToGenerator(/*#__PURE__*/LikesDislikes_regenerator().m(function _callee2(e) {
          return LikesDislikes_regenerator().w(function (_context2) {
            while (1) switch (_context2.n) {
              case 0:
                _context2.n = 1;
                return StatusHandler("enable_like_dislikes", !settings["enable_like_dislikes"]);
              case 1:
                return _context2.a(2);
            }
          }, _callee2);
        }));
        return function (_x3) {
          return _ref2.apply(this, arguments);
        };
      }()),
      size: "small",
      style: {
        backgroundColor: "transparent"
      }
    }, /*#__PURE__*/LikesDislikes_React.createElement(LikesDislikes_Meta, {
      title: LikesDislikes_("Enable Like Dislikes", "authorsy"),
      description: LikesDislikes_("Enable like dislike box on frontend.", "authorsy")
    })),
    extra: /*#__PURE__*/LikesDislikes_React.createElement(LikesDislikes_Switch, {
      onClick: /*#__PURE__*/LikesDislikes_asyncToGenerator(/*#__PURE__*/LikesDislikes_regenerator().m(function _callee3() {
        return LikesDislikes_regenerator().w(function (_context3) {
          while (1) switch (_context3.n) {
            case 0:
              _context3.n = 1;
              return StatusHandler("enable_like_dislikes", !settings["enable_like_dislikes"]);
            case 1:
              return _context3.a(2);
          }
        }, _callee3);
      })),
      checked: settings["enable_like_dislikes"]
    }),
    showArrow: false
  }, /*#__PURE__*/LikesDislikes_React.createElement(forms_LikeDislikeForm, null))));
}
/* harmony default export */ const settings_LikesDislikes = (LikesDislikes);
;// ./assets/src/admin/components/PluginSidebar.js
function PluginSidebar_slicedToArray(r, e) { return PluginSidebar_arrayWithHoles(r) || PluginSidebar_iterableToArrayLimit(r, e) || PluginSidebar_unsupportedIterableToArray(r, e) || PluginSidebar_nonIterableRest(); }
function PluginSidebar_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function PluginSidebar_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return PluginSidebar_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? PluginSidebar_arrayLikeToArray(r, a) : void 0; } }
function PluginSidebar_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function PluginSidebar_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function PluginSidebar_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var PluginSidebar_React = window.React;
var PluginSidebar_useState = PluginSidebar_React.useState,
  PluginSidebar_useEffect = PluginSidebar_React.useEffect;
var PluginSidebar_ = wp.i18n.__;
var PluginSidebar_window$antd = window.antd,
  PluginSidebar_Card = PluginSidebar_window$antd.Card,
  PluginSidebar_Typography = PluginSidebar_window$antd.Typography,
  Space = PluginSidebar_window$antd.Space;
var PluginSidebar_Title = PluginSidebar_Typography.Title,
  PluginSidebar_Text = PluginSidebar_Typography.Text;


/**
 * Fallback avatar colors, picked deterministically from the plugin slug so a
 * plugin without a WordPress.org icon still gets a stable colored badge.
 */
var FALLBACK_COLORS = ["#275CDE", "#16a34a", "#7c3aed", "#db2777", "#ea580c", "#0891b2"];
var colorFromSlug = function colorFromSlug() {
  var slug = arguments.length > 0 && arguments[0] !== undefined ? arguments[0] : "";
  var hash = 0;
  for (var i = 0; i < slug.length; i++) {
    hash = slug.charCodeAt(i) + ((hash << 5) - hash);
  }
  return FALLBACK_COLORS[Math.abs(hash) % FALLBACK_COLORS.length];
};

/**
 * Authorsy logo (white icon used in the admin menu).
 */
var authorsyLogo = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIGZpbGw9IiNmZmZmZmYiIHZpZXdCb3g9IjAgMCA2NDAgNTEyIj48cGF0aCBkPSJNMjI0IDBhMTI4IDEyOCAwIDEgMSAwIDI1NkExMjggMTI4IDAgMSAxIDIyNCAwek0xNzguMyAzMDRoOTEuNGMxMS44IDAgMjMuNCAxLjIgMzQuNSAzLjNjLTIuMSAxOC41IDcuNCAzNS42IDIxLjggNDQuOGMtMTYuNiAxMC42LTI2LjcgMzEuNi0yMCA1My4zYzQgMTIuOSA5LjQgMjUuNSAxNi40IDM3LjZzMTUuMiAyMy4xIDI0LjQgMzNjMTUuNyAxNi45IDM5LjYgMTguNCA1Ny4yIDguN3YuOWMwIDkuMiAyLjcgMTguNSA3LjkgMjYuM0gyOS43QzEzLjMgNTEyIDAgNDk4LjcgMCA0ODIuM0MwIDM4My44IDc5LjggMzA0IDE3OC4zIDMwNHpNNDM2IDIxOC4yYzAtNyA0LjUtMTMuMyAxMS4zLTE0LjhjMTAuNS0yLjQgMjEuNS0zLjcgMzIuNy0zLjdzMjIuMiAxLjMgMzIuNyAzLjdjNi44IDEuNSAxMS4zIDcuOCAxMS4zIDE0Ljh2MzAuNmM3LjkgMy40IDE1LjQgNy43IDIyLjMgMTIuOGwyNC45LTE0LjNjNi4xLTMuNSAxMy43LTIuNyAxOC41IDIuNGM3LjYgOC4xIDE0LjMgMTcuMiAyMC4xIDI3LjJzMTAuMyAyMC40IDEzLjUgMzFjMi4xIDYuNy0xLjEgMTMuNy03LjIgMTcuMmwtMjUgMTQuNGMuNCA0IC43IDguMSAuNyAxMi4zcy0uMiA4LjItLjcgMTIuM2wyNSAxNC40YzYuMSAzLjUgOS4yIDEwLjUgNy4yIDE3LjJjLTMuMyAxMC42LTcuOCAyMS0xMy41IDMxcy0xMi41IDE5LjEtMjAuMSAyNy4yYy00LjggNS4xLTEyLjUgNS45LTE4LjUgMi40bC0yNC45LTE0LjNjLTYuOSA1LjEtMTQuMyA5LjQtMjIuMyAxMi44bDAgMzAuNmMwIDctNC41IDEzLjMtMTEuMyAxNC44Yy0xMC41IDIuNC0yMS41IDMuNy0zMi43IDMuN3MtMjIuMi0xLjMtMzIuNy0zLjdjLTYuOC0xLjUtMTEuMy03LjgtMTEuMy0xNC44VjQ1NC44Yy04LTMuNC0xNS42LTcuNy0yMi41LTEyLjlsLTI0LjcgMTQuM2MtNi4xIDMuNS0xMy43IDIuNy0xOC41LTIuNGMtNy42LTguMS0xNC4zLTE3LjItMjAuMS0yNy4ycy0xMC4zLTIwLjQtMTMuNS0zMWMtMi4xLTYuNyAxLjEtMTMuNyA3LjItMTcuMmwyNC44LTE0LjNjLS40LTQuMS0uNy04LjItLjctMTIuNHMuMi04LjMgLjctMTIuNEwzNDMuOCAzMjVjLTYuMS0zLjUtOS4yLTEwLjUtNy4yLTE3LjJjMy4zLTEwLjYgNy43LTIxIDEzLjUtMzFzMTIuNS0xOS4xIDIwLjEtMjcuMmM0LjgtNS4xIDEyLjQtNS45IDE4LjUtMi40bDI0LjggMTQuM2M2LjktNS4xIDE0LjUtOS40IDIyLjUtMTIuOVYyMTguMnptOTIuMSAxMzMuNWE0OC4xIDQ4LjEgMCAxIDAgLTk2LjEgMCA0OC4xIDQ4LjEgMCAxIDAgOTYuMSAweiIvPjwvc3ZnPg==";
var ArrowIcon = function ArrowIcon() {
  return /*#__PURE__*/PluginSidebar_React.createElement("svg", {
    className: "authorsy-sidebar-link__icon",
    width: "14",
    height: "14",
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: "2",
    strokeLinecap: "round",
    strokeLinejoin: "round"
  }, /*#__PURE__*/PluginSidebar_React.createElement("line", {
    x1: "7",
    y1: "17",
    x2: "17",
    y2: "7"
  }), /*#__PURE__*/PluginSidebar_React.createElement("polyline", {
    points: "7 7 17 7 17 17"
  }));
};
var StarIcon = function StarIcon() {
  return /*#__PURE__*/PluginSidebar_React.createElement("svg", {
    className: "authorsy-sidebar-link__icon",
    width: "14",
    height: "14",
    viewBox: "0 0 24 24",
    fill: "currentColor",
    stroke: "none"
  }, /*#__PURE__*/PluginSidebar_React.createElement("polygon", {
    points: "12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"
  }));
};

/**
 * Sidebar shown on the Settings and Shortcodes pages with quick links and
 * recommended plugins.
 */
function PluginSidebar() {
  var _useState = PluginSidebar_useState([]),
    _useState2 = PluginSidebar_slicedToArray(_useState, 2),
    otherPlugins = _useState2[0],
    setOtherPlugins = _useState2[1];
  PluginSidebar_useEffect(function () {
    var active = true;
    getAuthorPlugins({
      method: "get"
    }).then(function (res) {
      if (active && Array.isArray(res === null || res === void 0 ? void 0 : res.data)) {
        setOtherPlugins(res.data);
      }
    })["catch"](function () {
      // Silently ignore — the "Our Other Plugins" card just stays hidden.
    });
    return function () {
      active = false;
    };
  }, []);
  var links = [{
    label: PluginSidebar_("Documentation", "authorsy"),
    href: "https://apselo.com/docs/",
    icon: /*#__PURE__*/PluginSidebar_React.createElement(ArrowIcon, null)
  }, {
    label: PluginSidebar_("Get Support", "authorsy"),
    href: "https://apselo.com/support/",
    icon: /*#__PURE__*/PluginSidebar_React.createElement(ArrowIcon, null)
  }, {
    label: PluginSidebar_("Leave a Review", "authorsy"),
    href: "https://wordpress.org/support/plugin/authorsy/reviews/#new-post",
    icon: /*#__PURE__*/PluginSidebar_React.createElement(StarIcon, null)
  }, {
    label: PluginSidebar_("Visit Website", "authorsy"),
    href: "https://apselo.com/authorsy",
    icon: /*#__PURE__*/PluginSidebar_React.createElement(ArrowIcon, null)
  }];
  return /*#__PURE__*/PluginSidebar_React.createElement("div", {
    className: "authorsy-plugin-sidebar"
  }, /*#__PURE__*/PluginSidebar_React.createElement(PluginSidebar_Card, {
    className: "authorsy-sidebar-card",
    bordered: false
  }, /*#__PURE__*/PluginSidebar_React.createElement("div", {
    className: "authorsy-sidebar-head"
  }, /*#__PURE__*/PluginSidebar_React.createElement("span", {
    className: "authorsy-sidebar-logo"
  }, /*#__PURE__*/PluginSidebar_React.createElement("img", {
    src: authorsyLogo,
    alt: PluginSidebar_("Authorsy", "authorsy")
  })), /*#__PURE__*/PluginSidebar_React.createElement("div", null, /*#__PURE__*/PluginSidebar_React.createElement(PluginSidebar_Title, {
    level: 5,
    className: "authorsy-sidebar-title"
  }, PluginSidebar_("Authorsy", "authorsy")), /*#__PURE__*/PluginSidebar_React.createElement(PluginSidebar_Text, {
    type: "secondary"
  }, PluginSidebar_("by Apselo", "authorsy")))), /*#__PURE__*/PluginSidebar_React.createElement(PluginSidebar_Text, {
    type: "secondary",
    className: "authorsy-sidebar-desc"
  }, PluginSidebar_("Customizable author boxes, multiple authors, guest authors, and post ratings for WordPress.", "authorsy")), /*#__PURE__*/PluginSidebar_React.createElement(Space, {
    direction: "vertical",
    size: 10,
    className: "authorsy-sidebar-links"
  }, links.map(function (link) {
    return /*#__PURE__*/PluginSidebar_React.createElement("a", {
      key: link.label,
      className: "authorsy-sidebar-link",
      href: link.href,
      target: "_blank",
      rel: "noopener noreferrer"
    }, /*#__PURE__*/PluginSidebar_React.createElement("span", null, link.label), link.icon);
  }))), otherPlugins.length > 0 && /*#__PURE__*/PluginSidebar_React.createElement(PluginSidebar_Card, {
    className: "authorsy-sidebar-card",
    bordered: false
  }, /*#__PURE__*/PluginSidebar_React.createElement(PluginSidebar_Title, {
    level: 5,
    className: "authorsy-sidebar-subtitle"
  }, PluginSidebar_("Our Other Plugins", "authorsy")), otherPlugins.map(function (plugin) {
    return /*#__PURE__*/PluginSidebar_React.createElement("a", {
      key: plugin.slug,
      className: "authorsy-sidebar-plugin",
      href: plugin.url,
      target: "_blank",
      rel: "noopener noreferrer"
    }, plugin.icon ? /*#__PURE__*/PluginSidebar_React.createElement("img", {
      className: "authorsy-sidebar-plugin__icon",
      src: plugin.icon,
      alt: plugin.name,
      width: "40",
      height: "40",
      loading: "lazy"
    }) : /*#__PURE__*/PluginSidebar_React.createElement("span", {
      className: "authorsy-sidebar-plugin__icon authorsy-sidebar-plugin__icon--fallback",
      style: {
        backgroundColor: colorFromSlug(plugin.slug)
      }
    }, (plugin.name || plugin.slug || "?").charAt(0).toUpperCase()), /*#__PURE__*/PluginSidebar_React.createElement("div", null, /*#__PURE__*/PluginSidebar_React.createElement(PluginSidebar_Text, {
      strong: true,
      className: "authorsy-sidebar-plugin__title"
    }, plugin.name), /*#__PURE__*/PluginSidebar_React.createElement(PluginSidebar_Text, {
      type: "secondary",
      className: "authorsy-sidebar-plugin__desc"
    }, plugin.desc)));
  })));
}
/* harmony default export */ const components_PluginSidebar = (PluginSidebar);
;// ./assets/src/admin/pages/settings/index.js
var settings_React = window.React;
var settings_useEffect = settings_React.useEffect;
var settings_ = wp.i18n.__;

var settings_window$antd = window.antd,
  Tabs = settings_window$antd.Tabs,
  settings_Row = settings_window$antd.Row,
  settings_Col = settings_window$antd.Col;







var Settings = function Settings() {
  var _useSettings = hooks_useSettings(),
    getSettingsData = _useSettings.getSettingsData;
  settings_useEffect(function () {
    /**
     * Hnadler to get settings data from api, and set it to the settings reducer.
     */
    getSettingsData();
  }, []);

  /**
  * Tabs data
  */
  var tabsData = [{
    label: settings_("Author Box Settings", "authorsy"),
    key: "general",
    children: /*#__PURE__*/settings_React.createElement(settings_General, null)
  }, {
    label: settings_("Author On Hover", "authorsy"),
    key: "author-on-hover",
    children: /*#__PURE__*/settings_React.createElement(settings_AuthorOnHover, null)
  }, {
    label: settings_("Author Box Layouts", "authorsy"),
    key: "layout",
    children: /*#__PURE__*/settings_React.createElement(settings_Layouts, null)
  }, {
    label: settings_("Likes & Dislikes", "authorsy"),
    key: "likes-dislikes",
    children: /*#__PURE__*/settings_React.createElement(settings_LikesDislikes, null)
  }, {
    label: settings_("Styles", "authorsy"),
    key: "styles",
    children: /*#__PURE__*/settings_React.createElement(settings_Styles, null)
  }];
  return /*#__PURE__*/settings_React.createElement(settings_React.Fragment, null, /*#__PURE__*/settings_React.createElement(MainPageHeader, {
    className: "mb-60",
    title: settings_("Settings", "authorsy")
  }), /*#__PURE__*/settings_React.createElement(settings_Row, {
    gutter: [30, 15]
  }, /*#__PURE__*/settings_React.createElement(settings_Col, {
    xs: 24,
    md: 18
  }, /*#__PURE__*/settings_React.createElement(Tabs, {
    defaultActiveKey: "general",
    size: "large",
    className: "authorsy-settings-wrapper",
    items: tabsData,
    tabPosition: "left",
    tabBarGutter: "0"
  })), /*#__PURE__*/settings_React.createElement(settings_Col, {
    xs: 24,
    md: 6,
    className: "powerfull-theme"
  }, /*#__PURE__*/settings_React.createElement(components_PluginSidebar, null))));
};
/* harmony default export */ const settings = (Settings);
;// ./assets/src/admin/pages/author/index.js
function author_slicedToArray(r, e) { return author_arrayWithHoles(r) || author_iterableToArrayLimit(r, e) || author_unsupportedIterableToArray(r, e) || author_nonIterableRest(); }
function author_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function author_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return author_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? author_arrayLikeToArray(r, a) : void 0; } }
function author_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function author_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function author_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var _window$React = window.React,
  author_useState = _window$React.useState,
  author_useEffect = _window$React.useEffect;


var author_Skeleton = window.antd.Skeleton;
var author_ = wp.i18n.__;
function Author() {
  var _useState = author_useState(false),
    _useState2 = author_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var _useSettings = hooks_useSettings(),
    getSettingsData = _useSettings.getSettingsData;
  author_useEffect(function () {
    getSettingsData();
    return function () {};
  }, []);
  return /*#__PURE__*/React.createElement(React.Fragment, null, loading ? /*#__PURE__*/React.createElement(author_Skeleton, {
    active: true
  }) : /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement("div", {
    className: "ea-author-list"
  }, /*#__PURE__*/React.createElement(Outlet, null))));
}
/* harmony default export */ const author = (Author);
;// ./assets/src/helper/helpers.js
/**
 * Upload image form wordpress media
 * @param {*} event
 * @param {*} setImageUrl
 * @returns media
 */

var UploadImageFromMedia = function UploadImageFromMedia(event, getImgURL, getImgID) {
  event.preventDefault();
  var mediaUploader;
  if (mediaUploader) {
    mediaUploader.open();
    return;
  }
  mediaUploader = wp.media.frames.file_frame = wp.media({
    title: "Choose Image",
    button: {
      text: "Choose Image"
    },
    library: {
      type: ["image"]
    },
    multiple: false
  });

  // When a file is selected, grab the URL and set it as the text field's value
  mediaUploader.on("select", function () {
    var attachmentURL = mediaUploader.state().get("selection").first().toJSON();
    getImgURL(attachmentURL.url);
    getImgID(attachmentURL.id);
  });

  // Open the uploader dialog
  var media = mediaUploader.open();
  return media;
};

// export const getCookie =(name) =>{
// 	const cookieString = document.cookie;
// 	const cookies = cookieString.split('; ');

// 	for (const cookie of cookies) {
// 	  const [cookieName, cookieValue] = cookie.split('=');
// 	  if (cookieName === name) {
// 		return cookieValue;
// 	  }
// 	}

// 	return null;
//   }

// export const setCookie =(postId, voteType) => {
//     // Set a cookie when the user votes
//     document.cookie = `authorsy_${postId}=${voteType}; expires=${new Date(
//         new Date().getTime() + 365 * 24 * 60 * 60 * 1000
//       ).toUTCString()}; path=/`;
// }
// export const deleteCookie =(postId, voteType) => {
//     // Set a cookie when the user votes
//     document.cookie = `authorsy_${postId}=${voteType}; expires=${new Date(
//         new Date().getTime() - 365 * 24 * 60 * 60 * 1000
//       ).toUTCString()}; path=/`;
// }
/**
 * Return the id as a string only when it is a positive integer, otherwise null.
 * Route/query ids must never be appended to REST paths unvalidated.
 *
 * @param {*} value
 * @returns {string|null}
 */
var getValidId = function getValidId(value) {
  var id = String(value !== null && value !== void 0 ? value : "").trim();
  return /^[1-9]\d*$/.test(id) ? id : null;
};
;// ./assets/src/admin/services/author.js
/* unused harmony import specifier */ var author_apiEndpoint;
function author_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return author_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (author_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, author_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, author_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), author_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", author_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), author_regeneratorDefine2(u), author_regeneratorDefine2(u, o, "Generator"), author_regeneratorDefine2(u, n, function () { return this; }), author_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (author_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function author_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } author_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { author_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, author_regeneratorDefine2(e, r, n, t); }
function author_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function author_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { author_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { author_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }




// Only positive integer ids are appended to REST paths, and always encoded.
var requestWithId = /*#__PURE__*/function () {
  var _ref = author_asyncToGenerator(/*#__PURE__*/author_regenerator().m(function _callee(base, id, config) {
    var suffix,
      validId,
      _args = arguments;
    return author_regenerator().w(function (_context) {
      while (1) switch (_context.n) {
        case 0:
          suffix = _args.length > 3 && _args[3] !== undefined ? _args[3] : "";
          validId = getValidId(id);
          if (validId) {
            _context.n = 1;
            break;
          }
          throw new Error("Invalid author id");
        case 1:
          return _context.a(2, request("".concat(base, "/").concat(encodeURIComponent(validId)).concat(suffix), config));
      }
    }, _callee);
  }));
  return function requestWithId(_x, _x2, _x3) {
    return _ref.apply(this, arguments);
  };
}();
var getAllAuthors = /*#__PURE__*/function () {
  var _ref2 = author_asyncToGenerator(/*#__PURE__*/author_regenerator().m(function _callee2(config) {
    return author_regenerator().w(function (_context2) {
      while (1) switch (_context2.n) {
        case 0:
          return _context2.a(2, request(apiEndpoint.authors.author, config));
      }
    }, _callee2);
  }));
  return function getAllAuthors(_x4) {
    return _ref2.apply(this, arguments);
  };
}();
var createAuthor = /*#__PURE__*/function () {
  var _ref3 = author_asyncToGenerator(/*#__PURE__*/author_regenerator().m(function _callee3(config) {
    return author_regenerator().w(function (_context3) {
      while (1) switch (_context3.n) {
        case 0:
          return _context3.a(2, request(apiEndpoint.authors.author, config));
      }
    }, _callee3);
  }));
  return function createAuthor(_x5) {
    return _ref3.apply(this, arguments);
  };
}();
var deleteAuthor = /*#__PURE__*/function () {
  var _ref4 = author_asyncToGenerator(/*#__PURE__*/author_regenerator().m(function _callee4(config, id) {
    return author_regenerator().w(function (_context4) {
      while (1) switch (_context4.n) {
        case 0:
          return _context4.a(2, requestWithId(apiEndpoint.authors.author, id, config));
      }
    }, _callee4);
  }));
  return function deleteAuthor(_x6, _x7) {
    return _ref4.apply(this, arguments);
  };
}();
var getSingleAuthor = /*#__PURE__*/function () {
  var _ref5 = author_asyncToGenerator(/*#__PURE__*/author_regenerator().m(function _callee5(config, id) {
    return author_regenerator().w(function (_context5) {
      while (1) switch (_context5.n) {
        case 0:
          return _context5.a(2, requestWithId(apiEndpoint.authors.author, id, config));
      }
    }, _callee5);
  }));
  return function getSingleAuthor(_x8, _x9) {
    return _ref5.apply(this, arguments);
  };
}();
var bulkDeleteAuthors = /*#__PURE__*/function () {
  var _ref6 = author_asyncToGenerator(/*#__PURE__*/author_regenerator().m(function _callee6(config) {
    return author_regenerator().w(function (_context6) {
      while (1) switch (_context6.n) {
        case 0:
          return _context6.a(2, request(apiEndpoint.authors.author, config));
      }
    }, _callee6);
  }));
  return function bulkDeleteAuthors(_x0) {
    return _ref6.apply(this, arguments);
  };
}();
var updateAuthor = /*#__PURE__*/function () {
  var _ref7 = author_asyncToGenerator(/*#__PURE__*/author_regenerator().m(function _callee7(config, id) {
    return author_regenerator().w(function (_context7) {
      while (1) switch (_context7.n) {
        case 0:
          return _context7.a(2, requestWithId(apiEndpoint.authors.author, id, config));
      }
    }, _callee7);
  }));
  return function updateAuthor(_x1, _x10) {
    return _ref7.apply(this, arguments);
  };
}();
var duplicateAuthor = /*#__PURE__*/function () {
  var _ref8 = author_asyncToGenerator(/*#__PURE__*/author_regenerator().m(function _callee8(config, id) {
    return author_regenerator().w(function (_context8) {
      while (1) switch (_context8.n) {
        case 0:
          return _context8.a(2, requestWithId(apiEndpoint.authors.duplicateAuthor, id, config));
      }
    }, _callee8);
  }));
  return function duplicateAuthor(_x11, _x12) {
    return _ref8.apply(this, arguments);
  };
}();
var updateAuthorPassword = /*#__PURE__*/(/* unused pure expression or super */ null && (function () {
  var _ref9 = author_asyncToGenerator(/*#__PURE__*/author_regenerator().m(function _callee9(config, id) {
    return author_regenerator().w(function (_context9) {
      while (1) switch (_context9.n) {
        case 0:
          return _context9.a(2, requestWithId(author_apiEndpoint.authors.author, id, config, "/update-password"));
      }
    }, _callee9);
  }));
  return function updateAuthorPassword(_x13, _x14) {
    return _ref9.apply(this, arguments);
  };
}()));
var authorSearch = /*#__PURE__*/function () {
  var _ref0 = author_asyncToGenerator(/*#__PURE__*/author_regenerator().m(function _callee0(config) {
    return author_regenerator().w(function (_context0) {
      while (1) switch (_context0.n) {
        case 0:
          return _context0.a(2, request(apiEndpoint.authors.search, config));
      }
    }, _callee0);
  }));
  return function authorSearch(_x15) {
    return _ref0.apply(this, arguments);
  };
}();

;// ./assets/src/svgIcon/svgIcon.js
var PlusIcon = function PlusIcon(_ref) {
  var _ref$color = _ref.color,
    color = _ref$color === void 0 ? "#f84270" : _ref$color,
    _ref$width = _ref.width,
    width = _ref$width === void 0 ? "15" : _ref$width,
    _ref$height = _ref.height,
    height = _ref$height === void 0 ? "15" : _ref$height;
  return /*#__PURE__*/React.createElement("span", {
    className: "anticon"
  }, /*#__PURE__*/React.createElement("svg", {
    xmlns: "http://www.w3.org/2000/svg",
    fill: color,
    width: width,
    height: height,
    viewBox: "0 0 448 512"
  }, /*#__PURE__*/React.createElement("path", {
    d: "M256 80c0-17.7-14.3-32-32-32s-32 14.3-32 32V224H48c-17.7 0-32 14.3-32 32s14.3 32 32 32H192V432c0 17.7 14.3 32 32 32s32-14.3 32-32V288H400c17.7 0 32-14.3 32-32s-14.3-32-32-32H256V80z"
  })));
};
var MinusIcon = function MinusIcon(_ref2) {
  var _ref2$color = _ref2.color,
    color = _ref2$color === void 0 ? "#f84270" : _ref2$color,
    _ref2$width = _ref2.width,
    width = _ref2$width === void 0 ? "15" : _ref2$width,
    _ref2$height = _ref2.height,
    height = _ref2$height === void 0 ? "15" : _ref2$height;
  return /*#__PURE__*/React.createElement("span", {
    className: "anticon"
  }, /*#__PURE__*/React.createElement("svg", {
    xmlns: "http://www.w3.org/2000/svg",
    fill: color,
    width: width,
    height: height,
    viewBox: "0 0 448 512"
  }, /*#__PURE__*/React.createElement("path", {
    d: "M432 256c0 17.7-14.3 32-32 32L48 288c-17.7 0-32-14.3-32-32s14.3-32 32-32l352 0c17.7 0 32 14.3 32 32z"
  })));
};
var EditIcon = function EditIcon(_ref3) {
  var _ref3$color = _ref3.color,
    color = _ref3$color === void 0 ? "#349e00" : _ref3$color,
    _ref3$width = _ref3.width,
    width = _ref3$width === void 0 ? "15" : _ref3$width,
    _ref3$height = _ref3.height,
    height = _ref3$height === void 0 ? "15" : _ref3$height;
  return /*#__PURE__*/React.createElement("span", {
    className: "anticon"
  }, /*#__PURE__*/React.createElement("svg", {
    xmlns: "http://www.w3.org/2000/svg",
    fill: color,
    width: width,
    height: height,
    viewBox: "0 0 512 512"
  }, /*#__PURE__*/React.createElement("path", {
    d: "M441 58.9L453.1 71c9.4 9.4 9.4 24.6 0 33.9L424 134.1 377.9 88 407 58.9c9.4-9.4 24.6-9.4 33.9 0zM209.8 256.2L344 121.9 390.1 168 255.8 302.2c-2.9 2.9-6.5 5-10.4 6.1l-58.5 16.7 16.7-58.5c1.1-3.9 3.2-7.5 6.1-10.4zM373.1 25L175.8 222.2c-8.7 8.7-15 19.4-18.3 31.1l-28.6 100c-2.4 8.4-.1 17.4 6.1 23.6s15.2 8.5 23.6 6.1l100-28.6c11.8-3.4 22.5-9.7 31.1-18.3L487 138.9c28.1-28.1 28.1-73.7 0-101.8L474.9 25C446.8-3.1 401.2-3.1 373.1 25zM88 64C39.4 64 0 103.4 0 152V424c0 48.6 39.4 88 88 88H360c48.6 0 88-39.4 88-88V312c0-13.3-10.7-24-24-24s-24 10.7-24 24V424c0 22.1-17.9 40-40 40H88c-22.1 0-40-17.9-40-40V152c0-22.1 17.9-40 40-40H200c13.3 0 24-10.7 24-24s-10.7-24-24-24H88z"
  })));
};
var DeleteIcon = function DeleteIcon(_ref4) {
  var _ref4$color = _ref4.color,
    color = _ref4$color === void 0 ? "#f84270" : _ref4$color,
    _ref4$width = _ref4.width,
    width = _ref4$width === void 0 ? "15" : _ref4$width,
    _ref4$height = _ref4.height,
    height = _ref4$height === void 0 ? "15" : _ref4$height;
  return /*#__PURE__*/React.createElement("span", {
    className: "anticon"
  }, /*#__PURE__*/React.createElement("svg", {
    xmlns: "http://www.w3.org/2000/svg",
    fill: color,
    width: width,
    height: height,
    viewBox: "0 0 24 24"
  }, /*#__PURE__*/React.createElement("path", {
    d: "M3 3H21V5H3z"
  }), /*#__PURE__*/React.createElement("path", {
    d: "M16.1,22H7.9c-1,0-1.9-0.7-2-1.7L4,4.1l2-0.2L7.9,20l8.2,0L18,3.9l2,0.2l-1.9,16.1C18,21.3,17.1,22,16.1,22z"
  }), /*#__PURE__*/React.createElement("path", {
    d: "M5,4l1.9,16.1c0.1,0.5,0.5,0.9,1,0.9h8.2 c0.5,0,0.9-0.4,1-0.9L19,4H5z",
    opacity: ".3"
  }), /*#__PURE__*/React.createElement("path", {
    d: "M15 3L15 4 9 4 9 3 10 2 14 2z"
  })));
};
var CloneIcon = function CloneIcon(_ref5) {
  var _ref5$color = _ref5.color,
    color = _ref5$color === void 0 ? "none" : _ref5$color,
    _ref5$width = _ref5.width,
    width = _ref5$width === void 0 ? "15" : _ref5$width,
    _ref5$height = _ref5.height,
    height = _ref5$height === void 0 ? "15" : _ref5$height;
  return /*#__PURE__*/React.createElement("span", {
    className: "anticon"
  }, /*#__PURE__*/React.createElement("svg", {
    width: width,
    height: height,
    viewBox: "0 0 15 15",
    fill: color,
    xmlns: "http://www.w3.org/2000/svg"
  }, /*#__PURE__*/React.createElement("g", {
    clipPath: "url(#clip0_5047_444)"
  }, /*#__PURE__*/React.createElement("path", {
    d: "M5 10H3.39375C1.9625 10 1.25 9.2875 1.25 7.85625V3.39375C1.25 1.9625 1.9625 1.25 3.39375 1.25H6.25C7.68125 1.25 8.39375 1.9625 8.39375 3.39375",
    stroke: "#606469",
    strokeWidth: "1.2",
    strokeLinecap: "round",
    strokeLinejoin: "round"
  }), /*#__PURE__*/React.createElement("path", {
    d: "M11.6055 13.75H8.74922C7.31797 13.75 6.60547 13.0375 6.60547 11.6062V7.14375C6.60547 5.7125 7.31797 5 8.74922 5H11.6055C13.0367 5 13.7492 5.7125 13.7492 7.14375V11.6062C13.7492 13.0375 13.0367 13.75 11.6055 13.75Z",
    stroke: "#606469",
    strokeWidth: "1.2",
    strokeLinecap: "round",
    strokeLinejoin: "round"
  }), /*#__PURE__*/React.createElement("path", {
    d: "M9.29297 9.375H11.3305",
    stroke: "#606469",
    strokeWidth: "1.2",
    strokeLinecap: "round",
    strokeLinejoin: "round"
  }), /*#__PURE__*/React.createElement("path", {
    d: "M10.3125 10.3939V8.35645",
    stroke: "#606469",
    strokeWidth: "1.2",
    strokeLinecap: "round",
    strokeLinejoin: "round"
  })), /*#__PURE__*/React.createElement("defs", null, /*#__PURE__*/React.createElement("clipPath", {
    id: "clip0_5047_444"
  }, /*#__PURE__*/React.createElement("rect", {
    width: "15",
    height: "15",
    fill: "white"
  })))));
};
var CloseFillIcon = function CloseFillIcon(_ref6) {
  var _ref6$color = _ref6.color,
    color = _ref6$color === void 0 ? "#0A1018" : _ref6$color,
    _ref6$width = _ref6.width,
    width = _ref6$width === void 0 ? "18" : _ref6$width,
    _ref6$height = _ref6.height,
    height = _ref6$height === void 0 ? "18" : _ref6$height;
  return /*#__PURE__*/React.createElement("span", {
    className: "anticon"
  }, /*#__PURE__*/React.createElement("svg", {
    width: width,
    height: height,
    viewBox: "0 0 18 18",
    fill: color,
    xmlns: "http://www.w3.org/2000/svg"
  }, /*#__PURE__*/React.createElement("path", {
    d: "M8.9998 1.8C5.0326 1.8 1.7998 5.0328 1.7998 9C1.7998 12.9672 5.0326 16.2 8.9998 16.2C12.967 16.2 16.1998 12.9672 16.1998 9C16.1998 5.0328 12.967 1.8 8.9998 1.8ZM11.419 10.656C11.6278 10.8648 11.6278 11.2104 11.419 11.4192C11.311 11.5272 11.1742 11.5776 11.0374 11.5776C10.9006 11.5776 10.7638 11.5272 10.6558 11.4192L8.9998 9.7632L7.3438 11.4192C7.2358 11.5272 7.099 11.5776 6.9622 11.5776C6.8254 11.5776 6.6886 11.5272 6.5806 11.4192C6.3718 11.2104 6.3718 10.8648 6.5806 10.656L8.2366 9L6.5806 7.344C6.3718 7.1352 6.3718 6.7896 6.5806 6.5808C6.7894 6.372 7.135 6.372 7.3438 6.5808L8.9998 8.2368L10.6558 6.5808C10.8646 6.372 11.2102 6.372 11.419 6.5808C11.6278 6.7896 11.6278 7.1352 11.419 7.344L9.763 9L11.419 10.656Z"
  })));
};
var SearchIcon = function SearchIcon(_ref7) {
  var _ref7$color = _ref7.color,
    color = _ref7$color === void 0 ? "#0A1018" : _ref7$color,
    _ref7$width = _ref7.width,
    width = _ref7$width === void 0 ? "18" : _ref7$width,
    _ref7$height = _ref7.height,
    height = _ref7$height === void 0 ? "18" : _ref7$height;
  return /*#__PURE__*/React.createElement("span", {
    className: "anticon"
  }, /*#__PURE__*/React.createElement("svg", {
    width: width,
    height: height,
    viewBox: "0 0 20 20",
    fill: color,
    xmlns: "http://www.w3.org/2000/svg"
  }, /*#__PURE__*/React.createElement("path", {
    fillRule: "evenodd",
    clipRule: "evenodd",
    d: "M9.2 3.6C6.10721 3.6 3.6 6.10721 3.6 9.2C3.6 12.2928 6.10721 14.8 9.2 14.8C10.7086 14.8 12.0779 14.2035 13.0848 13.2334C13.1059 13.2059 13.1291 13.1795 13.1542 13.1543C13.1794 13.1291 13.2059 13.106 13.2333 13.0849C14.2034 12.0779 14.8 10.7086 14.8 9.2C14.8 6.10721 12.2928 3.6 9.2 3.6ZM14.8255 13.6942C15.8108 12.4624 16.4 10.9 16.4 9.2C16.4 5.22355 13.1765 2 9.2 2C5.22355 2 2 5.22355 2 9.2C2 13.1765 5.22355 16.4 9.2 16.4C10.9 16.4 12.4624 15.8108 13.6941 14.8256L16.6342 17.7657C16.9467 18.0781 17.4532 18.0781 17.7656 17.7657C18.078 17.4533 18.078 16.9467 17.7656 16.6343L14.8255 13.6942Z"
  })));
};

;// ./assets/src/admin/pages/author/libs/lib.js
/* unused harmony import specifier */ var lib_updateAuthorPassword;
/* unused harmony import specifier */ var lib_createAuthor;
function lib_typeof(o) { "@babel/helpers - typeof"; return lib_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, lib_typeof(o); }
function lib_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function lib_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? lib_ownKeys(Object(t), !0).forEach(function (r) { lib_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : lib_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function lib_defineProperty(e, r, t) { return (r = lib_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function lib_toPropertyKey(t) { var i = lib_toPrimitive(t, "string"); return "symbol" == lib_typeof(i) ? i : i + ""; }
function lib_toPrimitive(t, r) { if ("object" != lib_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != lib_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function lib_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return lib_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (lib_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, lib_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, lib_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), lib_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", lib_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), lib_regeneratorDefine2(u), lib_regeneratorDefine2(u, o, "Generator"), lib_regeneratorDefine2(u, n, function () { return this; }), lib_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (lib_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function lib_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } lib_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { lib_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, lib_regeneratorDefine2(e, r, n, t); }
function lib_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function lib_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { lib_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { lib_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }

/**
 * update author api call
 * @param {*}  post_id
 * @param {*}  values
 * @returns
 */
var duplicateAuthorApi = /*#__PURE__*/function () {
  var _ref2 = lib_asyncToGenerator(/*#__PURE__*/lib_regenerator().m(function _callee(_ref) {
    var id, res, _t;
    return lib_regenerator().w(function (_context) {
      while (1) switch (_context.p = _context.n) {
        case 0:
          id = _ref.id;
          _context.p = 1;
          _context.n = 2;
          return duplicateAuthor({
            method: "PUT"
          }, id);
        case 2:
          res = _context.v;
          _context.n = 4;
          break;
        case 3:
          _context.p = 3;
          _t = _context.v;
          res = _t;
        case 4:
          return _context.a(2, res);
      }
    }, _callee, null, [[1, 3]]);
  }));
  return function duplicateAuthorApi(_x) {
    return _ref2.apply(this, arguments);
  };
}();
/**
 * update author api call
 * @param {*}  post_id
 * @param {*}  values
 * @returns
 */
var updateAuthorApi = /*#__PURE__*/function () {
  var _ref4 = lib_asyncToGenerator(/*#__PURE__*/lib_regenerator().m(function _callee2(_ref3) {
    var id, values, res, _t2;
    return lib_regenerator().w(function (_context2) {
      while (1) switch (_context2.p = _context2.n) {
        case 0:
          id = _ref3.id, values = _ref3.values;
          _context2.p = 1;
          _context2.n = 2;
          return updateAuthor({
            method: "PUT",
            data: lib_objectSpread({}, values)
          }, id);
        case 2:
          res = _context2.v;
          _context2.n = 4;
          break;
        case 3:
          _context2.p = 3;
          _t2 = _context2.v;
          res = _t2;
        case 4:
          return _context2.a(2, res);
      }
    }, _callee2, null, [[1, 3]]);
  }));
  return function updateAuthorApi(_x2) {
    return _ref4.apply(this, arguments);
  };
}();

/**
 * update author password api call
 * @param {*}  post_id
 * @param {*}  values
 * @returns response
 */

var updateAuthorPasswordApi = /*#__PURE__*/(/* unused pure expression or super */ null && (function () {
  var _ref6 = lib_asyncToGenerator(/*#__PURE__*/lib_regenerator().m(function _callee3(_ref5) {
    var id, values, res, _t3;
    return lib_regenerator().w(function (_context3) {
      while (1) switch (_context3.p = _context3.n) {
        case 0:
          id = _ref5.id, values = _ref5.values;
          _context3.p = 1;
          _context3.n = 2;
          return lib_updateAuthorPassword({
            method: "PUT",
            data: lib_objectSpread({}, values)
          }, id);
        case 2:
          res = _context3.v;
          _context3.n = 4;
          break;
        case 3:
          _context3.p = 3;
          _t3 = _context3.v;
          res = _t3;
        case 4:
          return _context3.a(2, res);
      }
    }, _callee3, null, [[1, 3]]);
  }));
  return function updateAuthorPasswordApi(_x3) {
    return _ref6.apply(this, arguments);
  };
}()));

/**
 * Create author api call
 * @param {*}  set author data

 * @returns response
 */

var createAuthorApi = /*#__PURE__*/(/* unused pure expression or super */ null && (function () {
  var _ref7 = lib_asyncToGenerator(/*#__PURE__*/lib_regenerator().m(function _callee4(data) {
    var res, _t4;
    return lib_regenerator().w(function (_context4) {
      while (1) switch (_context4.p = _context4.n) {
        case 0:
          _context4.p = 0;
          _context4.n = 1;
          return lib_createAuthor({
            method: "POST",
            data: lib_objectSpread({}, data)
          });
        case 1:
          res = _context4.v;
          _context4.n = 3;
          break;
        case 2:
          _context4.p = 2;
          _t4 = _context4.v;
          res = _t4;
        case 3:
          return _context4.a(2, res);
      }
    }, _callee4, null, [[0, 2]]);
  }));
  return function createAuthorApi(_x4) {
    return _ref7.apply(this, arguments);
  };
}()));

/**
 * get single  author by id api call
 * @param {*}  set author id

 * @returns response
 */

var getSingleAuthorApi = /*#__PURE__*/function () {
  var _ref8 = lib_asyncToGenerator(/*#__PURE__*/lib_regenerator().m(function _callee5(id) {
    var res, _t5;
    return lib_regenerator().w(function (_context5) {
      while (1) switch (_context5.p = _context5.n) {
        case 0:
          _context5.p = 0;
          _context5.n = 1;
          return getSingleAuthor({
            method: "GET"
          }, id);
        case 1:
          res = _context5.v;
          _context5.n = 3;
          break;
        case 2:
          _context5.p = 2;
          _t5 = _context5.v;
          res = _t5;
        case 3:
          return _context5.a(2, res);
      }
    }, _callee5, null, [[0, 2]]);
  }));
  return function getSingleAuthorApi(_x5) {
    return _ref8.apply(this, arguments);
  };
}();
;// ./assets/src/admin/pages/author/TableHeader.js
function TableHeader_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return TableHeader_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (TableHeader_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, TableHeader_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, TableHeader_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), TableHeader_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", TableHeader_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), TableHeader_regeneratorDefine2(u), TableHeader_regeneratorDefine2(u, o, "Generator"), TableHeader_regeneratorDefine2(u, n, function () { return this; }), TableHeader_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (TableHeader_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function TableHeader_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } TableHeader_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { TableHeader_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, TableHeader_regeneratorDefine2(e, r, n, t); }
function TableHeader_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function TableHeader_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { TableHeader_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { TableHeader_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
var TableHeader_React = window.React;
var _antd = antd,
  TableHeader_Button = _antd.Button,
  TableHeader_Space = _antd.Space,
  TableHeader_Tooltip = _antd.Tooltip;
var TableHeader_ = wp.i18n.__;



function TableHeader(_ref) {
  var showDeleteConfirm = _ref.showDeleteConfirm;
  var navigate = useNavigate();

  /**
  * On finish method that can handle author create
  * @param {Object} values
  */
  var duplicate = /*#__PURE__*/function () {
    var _ref2 = TableHeader_asyncToGenerator(/*#__PURE__*/TableHeader_regenerator().m(function _callee(record) {
      var id, res;
      return TableHeader_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            id = record.id;
            _context.n = 1;
            return duplicateAuthorApi({
              id: id
            });
          case 1:
            res = _context.v;
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function duplicate(_x) {
      return _ref2.apply(this, arguments);
    };
  }();

  /**
   *Handler for edit author
   * @param {author} e js author Object.
   * @param {Object} author single author object.
   */
  var handleEdit = function handleEdit(record) {
    navigate("update?id=".concat(record.id));
  };

  /**
   *   author data table column set
   */
  var columns = [{
    title: TableHeader_("ID", "authorsy"),
    dataIndex: "id",
    key: "id"
  }, {
    title: TableHeader_("Name", "authorsy"),
    dataIndex: "full_name",
    key: "full_name"
  }, {
    title: TableHeader_("Email", "authorsy"),
    dataIndex: "user_email",
    key: "email"
  }, {
    title: TableHeader_("Role", "authorsy"),
    dataIndex: "role",
    key: "role"
  }, {
    title: "Action",
    key: "action",
    render: function render(_, record) {
      return /*#__PURE__*/TableHeader_React.createElement(TableHeader_Space, {
        className: "tt-action-wrap",
        wrap: true
      }, /*#__PURE__*/TableHeader_React.createElement(TableHeader_Tooltip, {
        title: TableHeader_("Edit Author", "authorsy")
      }, /*#__PURE__*/TableHeader_React.createElement(TableHeader_Button, {
        type: "link",
        onClick: function onClick() {
          handleEdit(record);
        }
      }, /*#__PURE__*/TableHeader_React.createElement(EditIcon, null))), /*#__PURE__*/TableHeader_React.createElement(TableHeader_Tooltip, {
        title: TableHeader_("Delete Author", "authorsy")
      }, /*#__PURE__*/TableHeader_React.createElement(TableHeader_Button, {
        type: "link",
        onClick: function onClick() {
          showDeleteConfirm(record === null || record === void 0 ? void 0 : record.id);
        },
        danger: true
      }, /*#__PURE__*/TableHeader_React.createElement(DeleteIcon, null))));
    }
  }];
  return {
    columns: columns
  };
}
/* harmony default export */ const author_TableHeader = (TableHeader);
;// ./assets/src/admin/components/AddNewBtn.js

var AddNewBtn_ = wp.i18n.__;
var AddNewBtn_antd = antd,
  AddNewBtn_Button = AddNewBtn_antd.Button;
function AddNewBtn() {
  var navigate = useNavigate();
  return /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement(AddNewBtn_Button, {
    onClick: function onClick() {
      navigate("create-new");
    },
    type: "primary",
    size: "large"
  }, AddNewBtn_("Add New", "authorsy")));
}
/* harmony default export */ const components_AddNewBtn = (AddNewBtn);
;// ./assets/src/admin/pages/author/hooks/useBulkDelete.js
function useBulkDelete_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return useBulkDelete_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (useBulkDelete_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, useBulkDelete_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, useBulkDelete_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), useBulkDelete_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", useBulkDelete_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), useBulkDelete_regeneratorDefine2(u), useBulkDelete_regeneratorDefine2(u, o, "Generator"), useBulkDelete_regeneratorDefine2(u, n, function () { return this; }), useBulkDelete_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (useBulkDelete_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function useBulkDelete_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } useBulkDelete_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { useBulkDelete_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, useBulkDelete_regeneratorDefine2(e, r, n, t); }
function useBulkDelete_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function useBulkDelete_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { useBulkDelete_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { useBulkDelete_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function useBulkDelete_objectDestructuringEmpty(t) { if (null == t) throw new TypeError("Cannot destructure " + t); }
function useBulkDelete_slicedToArray(r, e) { return useBulkDelete_arrayWithHoles(r) || useBulkDelete_iterableToArrayLimit(r, e) || useBulkDelete_unsupportedIterableToArray(r, e) || useBulkDelete_nonIterableRest(); }
function useBulkDelete_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function useBulkDelete_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return useBulkDelete_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? useBulkDelete_arrayLikeToArray(r, a) : void 0; } }
function useBulkDelete_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function useBulkDelete_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function useBulkDelete_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var _React = React,
  useBulkDelete_useState = _React.useState;

/**
 *
 * @param {*} param0 setloading method
 * @param {*} param1 bulk delete api method
 * @param {*} param2 get all data after delete api method
 * @param {*} param3 data
 * @param {*} param4 action type
 * @returns rowSelection , selectedRowKeys , bulkDelete
 */
function useBulkDelete(_ref) {
  var _ref$setLoading = _ref.setLoading,
    setLoading = _ref$setLoading === void 0 ? true : _ref$setLoading,
    deleteAPi = _ref.deleteAPi,
    fetchAllData = _ref.fetchAllData,
    _ref$data = _ref.data,
    data = _ref$data === void 0 ? [] : _ref$data,
    action_type = _ref.action_type;
  var _useState = useBulkDelete_useState([]),
    _useState2 = useBulkDelete_slicedToArray(_useState, 2),
    selectedRowKeys = _useState2[0],
    setSelectedRowKeys = _useState2[1];
  var _useStateValue = useStateValue(),
    _useStateValue2 = useBulkDelete_slicedToArray(_useStateValue, 2);
  useBulkDelete_objectDestructuringEmpty(_useStateValue2[0]);
  var dispatch = _useStateValue2[1];
  /**
   * on change get table selection id
   */
  var onSelectChange = function onSelectChange(newSelectedRowKeys) {
    setSelectedRowKeys(newSelectedRowKeys);
  };

  /**
   * Row selection and deselect
   */
  var rowSelection = {
    selectedRowKeys: selectedRowKeys,
    onChange: onSelectChange
  };

  /**
   * @param
   * bulk delete to call api
   */
  var bulkDelete = /*#__PURE__*/function () {
    var _ref2 = useBulkDelete_asyncToGenerator(/*#__PURE__*/useBulkDelete_regenerator().m(function _callee() {
      var res;
      return useBulkDelete_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            setLoading(true);
            _context.n = 1;
            return deleteAPi({
              method: "DELETE",
              data: selectedRowKeys
            });
          case 1:
            res = _context.v;
            fetchAllData();
            setLoading(false);
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function bulkDelete() {
      return _ref2.apply(this, arguments);
    };
  }();
  return {
    rowSelection: rowSelection,
    selectedRowKeys: selectedRowKeys,
    bulkDelete: bulkDelete
  };
}
/* harmony default export */ const hooks_useBulkDelete = (useBulkDelete);
;// ./assets/src/admin/pages/author/hooks/useDebounceSearch.js
function useDebounceSearch_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return useDebounceSearch_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (useDebounceSearch_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, useDebounceSearch_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, useDebounceSearch_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), useDebounceSearch_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", useDebounceSearch_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), useDebounceSearch_regeneratorDefine2(u), useDebounceSearch_regeneratorDefine2(u, o, "Generator"), useDebounceSearch_regeneratorDefine2(u, n, function () { return this; }), useDebounceSearch_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (useDebounceSearch_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function useDebounceSearch_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } useDebounceSearch_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { useDebounceSearch_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, useDebounceSearch_regeneratorDefine2(e, r, n, t); }
function useDebounceSearch_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function useDebounceSearch_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { useDebounceSearch_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { useDebounceSearch_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function useDebounceSearch_objectDestructuringEmpty(t) { if (null == t) throw new TypeError("Cannot destructure " + t); }
function useDebounceSearch_slicedToArray(r, e) { return useDebounceSearch_arrayWithHoles(r) || useDebounceSearch_iterableToArrayLimit(r, e) || useDebounceSearch_unsupportedIterableToArray(r, e) || useDebounceSearch_nonIterableRest(); }
function useDebounceSearch_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function useDebounceSearch_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return useDebounceSearch_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? useDebounceSearch_arrayLikeToArray(r, a) : void 0; } }
function useDebounceSearch_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function useDebounceSearch_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function useDebounceSearch_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var useDebounceSearch_React = window.React;

function useDebounceSearch(_ref) {
  var SearchApi = _ref.SearchApi,
    setLoading = _ref.setLoading,
    perPage = _ref.perPage,
    pageNumber = _ref.pageNumber,
    action_type = _ref.action_type,
    setCount = _ref.setCount;
  var _useStateValue = useStateValue(),
    _useStateValue2 = useDebounceSearch_slicedToArray(_useStateValue, 2);
  useDebounceSearch_objectDestructuringEmpty(_useStateValue2[0]);
  var dispatch = _useStateValue2[1];

  // Debouncing in Javascript
  var getSearchData = /*#__PURE__*/function () {
    var _ref2 = useDebounceSearch_asyncToGenerator(/*#__PURE__*/useDebounceSearch_regenerator().m(function _callee(value) {
      var _res$data, _res$data2;
      var res;
      return useDebounceSearch_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            setLoading(true);
            _context.n = 1;
            return SearchApi({
              method: "GET",
              params: {
                per_page: perPage,
                paged: pageNumber,
                search: value
              }
            });
          case 1:
            res = _context.v;
            dispatch({
              type: action_type,
              payload: res === null || res === void 0 || (_res$data = res.data) === null || _res$data === void 0 || (_res$data = _res$data.data) === null || _res$data === void 0 ? void 0 : _res$data.items
            });
            setCount(res === null || res === void 0 || (_res$data2 = res.data) === null || _res$data2 === void 0 || (_res$data2 = _res$data2.data) === null || _res$data2 === void 0 ? void 0 : _res$data2.total);
            setLoading(false);
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function getSearchData(_x) {
      return _ref2.apply(this, arguments);
    };
  }();
  var searchDebounce = function searchDebounce(fn, d) {
    var timer;
    return function () {
      var _arguments = arguments;
      var context = this,
        args = arguments;
      clearTimeout(timer);
      timer = setTimeout(function () {
        getSearchData.apply(context, _arguments);
      }, d);
    };
  };
  var searchHandler = searchDebounce(getSearchData, 300);
  return {
    searchHandler: searchHandler
  };
}
/* harmony default export */ const hooks_useDebounceSearch = (useDebounceSearch);
;// ./assets/src/admin/pages/author/AuthorList.js
function AuthorList_typeof(o) { "@babel/helpers - typeof"; return AuthorList_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, AuthorList_typeof(o); }
function AuthorList_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function AuthorList_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? AuthorList_ownKeys(Object(t), !0).forEach(function (r) { AuthorList_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : AuthorList_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function AuthorList_defineProperty(e, r, t) { return (r = AuthorList_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function AuthorList_toPropertyKey(t) { var i = AuthorList_toPrimitive(t, "string"); return "symbol" == AuthorList_typeof(i) ? i : i + ""; }
function AuthorList_toPrimitive(t, r) { if ("object" != AuthorList_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != AuthorList_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function AuthorList_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return AuthorList_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (AuthorList_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, AuthorList_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, AuthorList_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), AuthorList_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", AuthorList_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), AuthorList_regeneratorDefine2(u), AuthorList_regeneratorDefine2(u, o, "Generator"), AuthorList_regeneratorDefine2(u, n, function () { return this; }), AuthorList_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (AuthorList_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function AuthorList_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } AuthorList_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { AuthorList_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, AuthorList_regeneratorDefine2(e, r, n, t); }
function AuthorList_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function AuthorList_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { AuthorList_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { AuthorList_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function AuthorList_slicedToArray(r, e) { return AuthorList_arrayWithHoles(r) || AuthorList_iterableToArrayLimit(r, e) || AuthorList_unsupportedIterableToArray(r, e) || AuthorList_nonIterableRest(); }
function AuthorList_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function AuthorList_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return AuthorList_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? AuthorList_arrayLikeToArray(r, a) : void 0; } }
function AuthorList_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function AuthorList_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function AuthorList_arrayWithHoles(r) { if (Array.isArray(r)) return r; }










var AuthorList_React = React,
  AuthorList_useState = AuthorList_React.useState,
  AuthorList_useEffect = AuthorList_React.useEffect;
var AuthorList_antd = antd,
  Table = AuthorList_antd.Table,
  AuthorList_Button = AuthorList_antd.Button,
  Modal = AuthorList_antd.Modal,
  AuthorList_Skeleton = AuthorList_antd.Skeleton,
  Empty = AuthorList_antd.Empty,
  AuthorList_Row = AuthorList_antd.Row,
  AuthorList_Col = AuthorList_antd.Col,
  AuthorList_Input = AuthorList_antd.Input,
  AuthorList_Form = AuthorList_antd.Form,
  AuthorList_Space = AuthorList_antd.Space;
var AuthorList_confirm = Modal.confirm;
var AuthorList_ = wp.i18n.__;

/**
 * Author list.
 *
 * @return {void}
 */
function AuthorList() {
  var _useState = AuthorList_useState(true),
    _useState2 = AuthorList_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var _useState3 = AuthorList_useState(1),
    _useState4 = AuthorList_slicedToArray(_useState3, 2),
    pageNumber = _useState4[0],
    setPageNumber = _useState4[1];
  var _useState5 = AuthorList_useState(20),
    _useState6 = AuthorList_slicedToArray(_useState5, 2),
    perPage = _useState6[0],
    setPerPage = _useState6[1];
  var _useState7 = AuthorList_useState(),
    _useState8 = AuthorList_slicedToArray(_useState7, 2),
    count = _useState8[0],
    setCount = _useState8[1];
  var _useStateValue = useStateValue(),
    _useStateValue2 = AuthorList_slicedToArray(_useStateValue, 2),
    author = _useStateValue2[0].author,
    dispatch = _useStateValue2[1];
  var authorData = author.authors;
  /**
  * get all Author
  */
  var fetchAllData = /*#__PURE__*/function () {
    var _ref = AuthorList_asyncToGenerator(/*#__PURE__*/AuthorList_regenerator().m(function _callee() {
      var _res$data, _res$data2;
      var res;
      return AuthorList_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            _context.n = 1;
            return getAllAuthors({
              method: "GET",
              params: {
                per_page: perPage,
                paged: pageNumber
              }
            });
          case 1:
            res = _context.v;
            setLoading(false);
            dispatch({
              type: actions.SET_AUTHORS,
              payload: res === null || res === void 0 || (_res$data = res.data) === null || _res$data === void 0 || (_res$data = _res$data.data) === null || _res$data === void 0 ? void 0 : _res$data.items
            });
            setCount(res === null || res === void 0 || (_res$data2 = res.data) === null || _res$data2 === void 0 || (_res$data2 = _res$data2.data) === null || _res$data2 === void 0 ? void 0 : _res$data2.total);
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function fetchAllData() {
      return _ref.apply(this, arguments);
    };
  }();

  // bulk delete custom hooks call
  var _useBulkDelete = hooks_useBulkDelete({
      setLoading: setLoading,
      deleteAPi: bulkDeleteAuthors,
      data: authorData,
      fetchAllData: fetchAllData,
      action_type: actions.SET_AUTHORS
    }),
    rowSelection = _useBulkDelete.rowSelection,
    selectedRowKeys = _useBulkDelete.selectedRowKeys,
    bulkDelete = _useBulkDelete.bulkDelete;
  var hasSelected = selectedRowKeys.length > 0;

  /**
   *  api call for get all author
   */
  AuthorList_useEffect(function () {
    fetchAllData();
  }, [pageNumber, perPage]);

  /**
   * single author delete
   * @param {*} id author id
   */
  var deleteSingleAuthor = /*#__PURE__*/function () {
    var _ref2 = AuthorList_asyncToGenerator(/*#__PURE__*/AuthorList_regenerator().m(function _callee2(id) {
      var _res$data3;
      var res;
      return AuthorList_regenerator().w(function (_context2) {
        while (1) switch (_context2.n) {
          case 0:
            _context2.n = 1;
            return deleteAuthor({
              method: "DELETE"
            }, id);
          case 1:
            res = _context2.v;
            if ((res === null || res === void 0 || (_res$data3 = res.data) === null || _res$data3 === void 0 ? void 0 : _res$data3.status_code) == 200) {
              dispatch({
                type: actions.SET_AUTHORS,
                payload: authorData.filter(function (item) {
                  return item.id != id;
                })
              });
            }
          case 2:
            return _context2.a(2);
        }
      }, _callee2);
    }));
    return function deleteSingleAuthor(_x) {
      return _ref2.apply(this, arguments);
    };
  }();

  /**
   * @param id
   * Modal open when click delete button
   */
  var showDeleteConfirm = function showDeleteConfirm(id) {
    AuthorList_confirm({
      title: AuthorList_("Are you sure delete this author?", "authorsy"),
      okText: AuthorList_("Yes", "authorsy"),
      okType: "danger",
      cancelText: AuthorList_("No", "authorsy"),
      onOk: function onOk() {
        deleteSingleAuthor(id);
      }
    });
  };

  // search debounce custom hooks call
  var _useDebounceSearch = hooks_useDebounceSearch({
      SearchApi: authorSearch,
      setLoading: setLoading,
      perPage: perPage,
      pageNumber: pageNumber,
      action_type: actions.SET_AUTHORS,
      setCount: setCount
    }),
    searchHandler = _useDebounceSearch.searchHandler;
  var _TableHeader = author_TableHeader({
      showDeleteConfirm: showDeleteConfirm
    }),
    columns = _TableHeader.columns;
  return /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement(MainPageHeader, {
    className: "mb-40",
    title: AuthorList_("Authors", "authorsy")
  }), /*#__PURE__*/React.createElement("div", {
    className: "mb-10 authorsy-action-header"
  }, /*#__PURE__*/React.createElement(components_AddNewBtn, null), /*#__PURE__*/React.createElement(AuthorList_Form.Item, {
    className: "mb-0"
  }, /*#__PURE__*/React.createElement(AuthorList_Input, {
    type: "text",
    placeholder: AuthorList_("Search", "timetics"),
    prefix: /*#__PURE__*/React.createElement(SearchIcon, null),
    onChange: function onChange(e) {
      searchHandler(e.target.value);
    }
  }))), hasSelected && /*#__PURE__*/React.createElement(AuthorList_Space, {
    className: "tt-bulk-delete tt-mb-10"
  }, /*#__PURE__*/React.createElement(AuthorList_Button, {
    danger: true,
    onClick: function onClick(e) {
      AuthorList_confirm({
        title: AuthorList_("Are you sure delete selected authors?", "authorsy"),
        okText: AuthorList_("Yes", "authorsy"),
        okType: "danger",
        cancelText: AuthorList_("No", "authorsy"),
        onOk: function onOk() {
          bulkDelete();
        }
      });
    },
    loading: loading
  }, AuthorList_("Bulk Delete", "authorsy")), /*#__PURE__*/React.createElement("span", null, selectedRowKeys.length, " ", AuthorList_("items Selected", "authorsy"))), /*#__PURE__*/React.createElement(Table, {
    rowSelection: AuthorList_objectSpread({
      columnWidth: 40
    }, rowSelection),
    rowClassName: function rowClassName(record) {
      return record.status == 0 && "disabled-row";
    },
    columns: columns,
    dataSource: authorData,
    rowKey: function rowKey(record) {
      return record.id;
    },
    locale: {
      emptyText: loading ? /*#__PURE__*/React.createElement(AuthorList_Skeleton, {
        active: true
      }) : /*#__PURE__*/React.createElement(Empty, null)
    },
    sticky: true,
    scroll: {
      x: 1024,
      y: "calc(100vh - 250px)"
    },
    pagination: {
      total: count,
      defaultPageSize: perPage,
      showSizeChanger: true,
      pageSizeOptions: ["10", "20", "50", "100"],
      className: ["tt-ant-pagination"],
      onChange: function onChange(page_no, perPage) {
        setPageNumber(page_no);
        setPerPage(perPage);
        setLoading(true);
      }
    }
  }));
}
/* harmony default export */ const author_AuthorList = (AuthorList);
;// ./assets/src/admin/components/TextAreaInput.js
var TextAreaInput_excluded = ["className", "name", "label", "required", "rules", "labelCol", "wrapperCol"];
function TextAreaInput_objectWithoutProperties(e, t) { if (null == e) return {}; var o, r, i = TextAreaInput_objectWithoutPropertiesLoose(e, t); if (Object.getOwnPropertySymbols) { var n = Object.getOwnPropertySymbols(e); for (r = 0; r < n.length; r++) o = n[r], -1 === t.indexOf(o) && {}.propertyIsEnumerable.call(e, o) && (i[o] = e[o]); } return i; }
function TextAreaInput_objectWithoutPropertiesLoose(r, e) { if (null == r) return {}; var t = {}; for (var n in r) if ({}.hasOwnProperty.call(r, n)) { if (-1 !== e.indexOf(n)) continue; t[n] = r[n]; } return t; }
var TextAreaInput_window$antd = window.antd,
  TextAreaInput_Input = TextAreaInput_window$antd.Input,
  TextAreaInput_Form = TextAreaInput_window$antd.Form;
var TextAreaInput_TextArea = TextAreaInput_Input.TextArea;
function TextAreaInput(_ref) {
  var _ref$className = _ref.className,
    className = _ref$className === void 0 ? "" : _ref$className,
    name = _ref.name,
    _ref$label = _ref.label,
    label = _ref$label === void 0 ? "" : _ref$label,
    _ref$required = _ref.required,
    required = _ref$required === void 0 ? false : _ref$required,
    _ref$rules = _ref.rules,
    rules = _ref$rules === void 0 ? [] : _ref$rules,
    _ref$labelCol = _ref.labelCol,
    labelCol = _ref$labelCol === void 0 ? {} : _ref$labelCol,
    _ref$wrapperCol = _ref.wrapperCol,
    wrapperCol = _ref$wrapperCol === void 0 ? {} : _ref$wrapperCol,
    props = TextAreaInput_objectWithoutProperties(_ref, TextAreaInput_excluded);
  return /*#__PURE__*/React.createElement(TextAreaInput_Form.Item, {
    className: "ea-input ".concat(className),
    label: label,
    labelCol: labelCol,
    wrapperCol: wrapperCol,
    name: name,
    rules: rules
  }, /*#__PURE__*/React.createElement(TextAreaInput_TextArea, props));
}
/* harmony default export */ const components_TextAreaInput = (TextAreaInput);
;// ./assets/src/admin/pages/author/FormField.js
function FormField_slicedToArray(r, e) { return FormField_arrayWithHoles(r) || FormField_iterableToArrayLimit(r, e) || FormField_unsupportedIterableToArray(r, e) || FormField_nonIterableRest(); }
function FormField_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function FormField_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return FormField_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? FormField_arrayLikeToArray(r, a) : void 0; } }
function FormField_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function FormField_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function FormField_arrayWithHoles(r) { if (Array.isArray(r)) return r; }




var FormField_window$antd = window.antd,
  FormField_Row = FormField_window$antd.Row,
  FormField_Col = FormField_window$antd.Col,
  FormField_Form = FormField_window$antd.Form,
  FormField_Button = FormField_window$antd.Button;
var FormField_authorsy = window.authorsy;
var FormField_useState = window.React.useState;
var FormField_ = wp.i18n.__;
function FormField() {
  var _useSearchParams = useSearchParams(),
    _useSearchParams2 = FormField_slicedToArray(_useSearchParams, 1),
    searchParams = _useSearchParams2[0];
  return /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement(FormField_Row, {
    gutter: [16, 16]
  }, /*#__PURE__*/React.createElement(FormField_Col, {
    span: 12
  }, /*#__PURE__*/React.createElement(components_TextInput, {
    label: FormField_("First Name", "authorsy"),
    name: "first_name",
    type: "text",
    size: "small",
    rules: [{
      required: true,
      message: "First name is required!"
    }],
    placeholder: FormField_("Enter your first name", "authorsy")
  })), /*#__PURE__*/React.createElement(FormField_Col, {
    span: 12
  }, /*#__PURE__*/React.createElement(components_TextInput, {
    label: FormField_("Last Name", "authorsy"),
    name: "last_name",
    type: "text",
    size: "small",
    rules: [{
      required: true,
      message: "Last name is required!"
    }],
    placeholder: FormField_("Enter your last name", "authorsy")
  }))), /*#__PURE__*/React.createElement(components_TextInput, {
    label: FormField_("Email", "authorsy"),
    name: "user_email",
    type: "email",
    rules: [{
      required: true,
      message: "Email is required!"
    }],
    size: "small",
    placeholder: FormField_("Enter your email", "authorsy")
  }), /*#__PURE__*/React.createElement(components_SelectInput, {
    label: FormField_("Select User Role", "authorsy")
    // defaultValue="administrator"
    ,
    options: [{
      value: 'administrator',
      label: 'Administrator'
    }, {
      value: 'editor',
      label: 'Editor'
    }, {
      value: 'author',
      label: 'Author'
    }, {
      value: 'authorsy-guest',
      label: 'Guest'
    }],
    key: "role",
    colon: false,
    name: "role",
    placeholder: FormField_("Select user role", "authorsy"),
    rules: [{
      required: true,
      message: "user role is required!"
    }]
  }));
}
/* harmony default export */ const author_FormField = (FormField);
;// ./assets/src/admin/pages/author/UploadImage.js
var UploadImage_window$antd = window.antd,
  Image = UploadImage_window$antd.Image,
  UploadImage_Button = UploadImage_window$antd.Button,
  UploadImage_Space = UploadImage_window$antd.Space,
  Avatar = UploadImage_window$antd.Avatar;
var UploadImage_ = wp.i18n.__;

function UploadImage(_ref) {
  var profileImage = _ref.profileImage,
    setProfileImage = _ref.setProfileImage,
    setProfileImageId = _ref.setProfileImageId;
  return /*#__PURE__*/React.createElement(UploadImage_Space, {
    className: "profile-img-wrapper mb-20",
    align: "center",
    size: "middle"
  }, profileImage && /*#__PURE__*/React.createElement(Avatar, {
    size: 80,
    src: profileImage,
    alt: UploadImage_("profile photo", "authorsy")
  }), /*#__PURE__*/React.createElement(UploadImage_Button, {
    className: "tt-media-upload-btn",
    onClick: function onClick(event) {
      return UploadImageFromMedia(event, setProfileImage, setProfileImageId);
    }
  }, UploadImage_("Change Avatar", 'authorsy')));
}
;
/* harmony default export */ const author_UploadImage = (UploadImage);
;// ./assets/src/admin/pages/author/UpdateGeneralInfo.js
function UpdateGeneralInfo_typeof(o) { "@babel/helpers - typeof"; return UpdateGeneralInfo_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, UpdateGeneralInfo_typeof(o); }
function UpdateGeneralInfo_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function UpdateGeneralInfo_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? UpdateGeneralInfo_ownKeys(Object(t), !0).forEach(function (r) { UpdateGeneralInfo_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : UpdateGeneralInfo_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function UpdateGeneralInfo_defineProperty(e, r, t) { return (r = UpdateGeneralInfo_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function UpdateGeneralInfo_toPropertyKey(t) { var i = UpdateGeneralInfo_toPrimitive(t, "string"); return "symbol" == UpdateGeneralInfo_typeof(i) ? i : i + ""; }
function UpdateGeneralInfo_toPrimitive(t, r) { if ("object" != UpdateGeneralInfo_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != UpdateGeneralInfo_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function UpdateGeneralInfo_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return UpdateGeneralInfo_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (UpdateGeneralInfo_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, UpdateGeneralInfo_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, UpdateGeneralInfo_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), UpdateGeneralInfo_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", UpdateGeneralInfo_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), UpdateGeneralInfo_regeneratorDefine2(u), UpdateGeneralInfo_regeneratorDefine2(u, o, "Generator"), UpdateGeneralInfo_regeneratorDefine2(u, n, function () { return this; }), UpdateGeneralInfo_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (UpdateGeneralInfo_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function UpdateGeneralInfo_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } UpdateGeneralInfo_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { UpdateGeneralInfo_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, UpdateGeneralInfo_regeneratorDefine2(e, r, n, t); }
function UpdateGeneralInfo_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function UpdateGeneralInfo_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { UpdateGeneralInfo_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { UpdateGeneralInfo_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function UpdateGeneralInfo_slicedToArray(r, e) { return UpdateGeneralInfo_arrayWithHoles(r) || UpdateGeneralInfo_iterableToArrayLimit(r, e) || UpdateGeneralInfo_unsupportedIterableToArray(r, e) || UpdateGeneralInfo_nonIterableRest(); }
function UpdateGeneralInfo_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function UpdateGeneralInfo_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return UpdateGeneralInfo_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? UpdateGeneralInfo_arrayLikeToArray(r, a) : void 0; } }
function UpdateGeneralInfo_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function UpdateGeneralInfo_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function UpdateGeneralInfo_arrayWithHoles(r) { if (Array.isArray(r)) return r; }










var UpdateGeneralInfo_window$antd = window.antd,
  UpdateGeneralInfo_Button = UpdateGeneralInfo_window$antd.Button,
  UpdateGeneralInfo_Form = UpdateGeneralInfo_window$antd.Form,
  UpdateGeneralInfo_message = UpdateGeneralInfo_window$antd.message,
  UpdateGeneralInfo_Skeleton = UpdateGeneralInfo_window$antd.Skeleton,
  UpdateGeneralInfo_Row = UpdateGeneralInfo_window$antd.Row;
var UpdateGeneralInfo_ = wp.i18n.__;
var UpdateGeneralInfo_React = React,
  UpdateGeneralInfo_useState = UpdateGeneralInfo_React.useState,
  UpdateGeneralInfo_useEffect = UpdateGeneralInfo_React.useEffect;
var UpdateGeneralInfo_authorsy = window.authorsy;
function UpdateGeneralInfo() {
  var _useSettings = hooks_useSettings(),
    getSettingsData = _useSettings.getSettingsData;
  var _useStateValue = useStateValue(),
    _useStateValue2 = UpdateGeneralInfo_slicedToArray(_useStateValue, 2),
    _useStateValue2$ = _useStateValue2[0],
    authorReducer = _useStateValue2$.author,
    settingsReducer = _useStateValue2$.settings,
    dispatch = _useStateValue2[1];
  var author = authorReducer.author;
  var _useState = UpdateGeneralInfo_useState(false),
    _useState2 = UpdateGeneralInfo_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var _Form$useForm = UpdateGeneralInfo_Form.useForm(),
    _Form$useForm2 = UpdateGeneralInfo_slicedToArray(_Form$useForm, 1),
    form = _Form$useForm2[0];
  var _useSearchParams = useSearchParams(),
    _useSearchParams2 = UpdateGeneralInfo_slicedToArray(_useSearchParams, 1),
    searchParams = _useSearchParams2[0];
  var id = getValidId(searchParams.get("id")) || getValidId(UpdateGeneralInfo_authorsy === null || UpdateGeneralInfo_authorsy === void 0 ? void 0 : UpdateGeneralInfo_authorsy.current_user_id);
  var _useState3 = UpdateGeneralInfo_useState(""),
    _useState4 = UpdateGeneralInfo_slicedToArray(_useState3, 2),
    profileImage = _useState4[0],
    setProfileImage = _useState4[1];
  var _useState5 = UpdateGeneralInfo_useState(""),
    _useState6 = UpdateGeneralInfo_slicedToArray(_useState5, 2),
    profileImageId = _useState6[0],
    setProfileImageId = _useState6[1];

  /**
  * get author data
  */
  UpdateGeneralInfo_useEffect(function () {
    var loadData = /*#__PURE__*/function () {
      var _ref = UpdateGeneralInfo_asyncToGenerator(/*#__PURE__*/UpdateGeneralInfo_regenerator().m(function _callee() {
        return UpdateGeneralInfo_regenerator().w(function (_context) {
          while (1) switch (_context.n) {
            case 0:
              //TODO no need to call single author api here... already called in update page.
              if (id) {
                setLoading(true);
                form.setFieldsValue(author);
                setProfileImage(author === null || author === void 0 ? void 0 : author.image);
                setProfileImageId(author === null || author === void 0 ? void 0 : author.image_id);
                setLoading(false);
              }
            case 1:
              return _context.a(2);
          }
        }, _callee);
      }));
      return function loadData() {
        return _ref.apply(this, arguments);
      };
    }();
    loadData();
    return function () {};
  }, []);

  /**
   * On finish method that can handle author create
   * @param {Object} values
   */
  var onFinish = /*#__PURE__*/function () {
    var _ref2 = UpdateGeneralInfo_asyncToGenerator(/*#__PURE__*/UpdateGeneralInfo_regenerator().m(function _callee2(values) {
      var _res$data;
      var res;
      return UpdateGeneralInfo_regenerator().w(function (_context2) {
        while (1) switch (_context2.n) {
          case 0:
            setLoading(true);
            _context2.n = 1;
            return updateAuthorApi({
              id: id,
              values: UpdateGeneralInfo_objectSpread(UpdateGeneralInfo_objectSpread(UpdateGeneralInfo_objectSpread({}, author), values), {}, {
                image: profileImageId ? profileImageId : profileImage,
                image_id: profileImageId
              })
            });
          case 1:
            res = _context2.v;
            dispatch({
              type: actions.SET_AUTHOR,
              payload: res === null || res === void 0 || (_res$data = res.data) === null || _res$data === void 0 ? void 0 : _res$data.data
            });
            setLoading(false);
          case 2:
            return _context2.a(2);
        }
      }, _callee2);
    }));
    return function onFinish(_x) {
      return _ref2.apply(this, arguments);
    };
  }();

  /**
   * On finish faild method that can handle author create faild
   * @param {Object} values
   */
  var onFinishFailed = function onFinishFailed(errorInfo) {
    UpdateGeneralInfo_message.error(errorInfo);
  };
  if (!author) {
    return /*#__PURE__*/React.createElement(UpdateGeneralInfo_Skeleton, {
      active: true
    });
  }
  return /*#__PURE__*/React.createElement(UpdateGeneralInfo_Form, {
    form: form,
    name: "author_update_form",
    layout: "vertical",
    autoComplete: "off",
    onFinish: onFinish,
    onFinishFailed: onFinishFailed,
    initialValues: author
  }, /*#__PURE__*/React.createElement(author_UploadImage, {
    profileImage: profileImage,
    setProfileImage: setProfileImage,
    setProfileImageId: setProfileImageId
  }), /*#__PURE__*/React.createElement(author_FormField, null), /*#__PURE__*/React.createElement(components_TextInput, {
    label: UpdateGeneralInfo_("Designation", "authorsy"),
    name: "designation",
    type: "text",
    size: "small",
    placeholder: UpdateGeneralInfo_("Enter your designation", "authorsy")
  }), /*#__PURE__*/React.createElement(components_TextAreaInput, {
    label: UpdateGeneralInfo_("Author Description", "authorsy"),
    name: "description",
    placeholder: UpdateGeneralInfo_("About the author", "authorsy")
  }), /*#__PURE__*/React.createElement(UpdateGeneralInfo_Row, {
    justify: "end"
  }, /*#__PURE__*/React.createElement(UpdateGeneralInfo_Button, {
    type: "primary",
    htmlType: "submit",
    size: "large",
    loading: loading
  }, UpdateGeneralInfo_("Update Info", "authorsy"))));
}
/* harmony default export */ const author_UpdateGeneralInfo = (UpdateGeneralInfo);
;// ./assets/src/admin/components/PasswordInput.js
var PasswordInput_excluded = ["className", "name", "label", "required", "rules", "labelCol", "wrapperCol"];
function PasswordInput_extends() { return PasswordInput_extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, PasswordInput_extends.apply(null, arguments); }
function PasswordInput_objectWithoutProperties(e, t) { if (null == e) return {}; var o, r, i = PasswordInput_objectWithoutPropertiesLoose(e, t); if (Object.getOwnPropertySymbols) { var n = Object.getOwnPropertySymbols(e); for (r = 0; r < n.length; r++) o = n[r], -1 === t.indexOf(o) && {}.propertyIsEnumerable.call(e, o) && (i[o] = e[o]); } return i; }
function PasswordInput_objectWithoutPropertiesLoose(r, e) { if (null == r) return {}; var t = {}; for (var n in r) if ({}.hasOwnProperty.call(r, n)) { if (-1 !== e.indexOf(n)) continue; t[n] = r[n]; } return t; }
var PasswordInput_window$antd = window.antd,
  PasswordInput_Input = PasswordInput_window$antd.Input,
  PasswordInput_Form = PasswordInput_window$antd.Form;
function PasswordInput(_ref) {
  var _ref$className = _ref.className,
    className = _ref$className === void 0 ? "" : _ref$className,
    name = _ref.name,
    _ref$label = _ref.label,
    label = _ref$label === void 0 ? "" : _ref$label,
    _ref$required = _ref.required,
    required = _ref$required === void 0 ? false : _ref$required,
    _ref$rules = _ref.rules,
    rules = _ref$rules === void 0 ? [] : _ref$rules,
    _ref$labelCol = _ref.labelCol,
    labelCol = _ref$labelCol === void 0 ? {} : _ref$labelCol,
    _ref$wrapperCol = _ref.wrapperCol,
    wrapperCol = _ref$wrapperCol === void 0 ? {} : _ref$wrapperCol,
    props = PasswordInput_objectWithoutProperties(_ref, PasswordInput_excluded);
  return /*#__PURE__*/React.createElement(PasswordInput_Form.Item, {
    className: "ea-input ".concat(className),
    label: label,
    labelCol: labelCol,
    wrapperCol: wrapperCol,
    name: name,
    rules: rules
  }, /*#__PURE__*/React.createElement(PasswordInput_Input.Password, PasswordInput_extends({}, props, {
    size: "middle"
  })));
}
/* harmony default export */ const components_PasswordInput = (PasswordInput);
;// ./assets/src/admin/pages/author/UpdatePassowrd.js
function UpdatePassowrd_typeof(o) { "@babel/helpers - typeof"; return UpdatePassowrd_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, UpdatePassowrd_typeof(o); }
function UpdatePassowrd_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return UpdatePassowrd_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (UpdatePassowrd_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, UpdatePassowrd_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, UpdatePassowrd_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), UpdatePassowrd_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", UpdatePassowrd_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), UpdatePassowrd_regeneratorDefine2(u), UpdatePassowrd_regeneratorDefine2(u, o, "Generator"), UpdatePassowrd_regeneratorDefine2(u, n, function () { return this; }), UpdatePassowrd_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (UpdatePassowrd_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function UpdatePassowrd_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } UpdatePassowrd_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { UpdatePassowrd_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, UpdatePassowrd_regeneratorDefine2(e, r, n, t); }
function UpdatePassowrd_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function UpdatePassowrd_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? UpdatePassowrd_ownKeys(Object(t), !0).forEach(function (r) { UpdatePassowrd_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : UpdatePassowrd_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function UpdatePassowrd_defineProperty(e, r, t) { return (r = UpdatePassowrd_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function UpdatePassowrd_toPropertyKey(t) { var i = UpdatePassowrd_toPrimitive(t, "string"); return "symbol" == UpdatePassowrd_typeof(i) ? i : i + ""; }
function UpdatePassowrd_toPrimitive(t, r) { if ("object" != UpdatePassowrd_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != UpdatePassowrd_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function UpdatePassowrd_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function UpdatePassowrd_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { UpdatePassowrd_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { UpdatePassowrd_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function UpdatePassowrd_slicedToArray(r, e) { return UpdatePassowrd_arrayWithHoles(r) || UpdatePassowrd_iterableToArrayLimit(r, e) || UpdatePassowrd_unsupportedIterableToArray(r, e) || UpdatePassowrd_nonIterableRest(); }
function UpdatePassowrd_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function UpdatePassowrd_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return UpdatePassowrd_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? UpdatePassowrd_arrayLikeToArray(r, a) : void 0; } }
function UpdatePassowrd_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function UpdatePassowrd_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function UpdatePassowrd_arrayWithHoles(r) { if (Array.isArray(r)) return r; }




var UpdatePassowrd_authorsy = window.authorsy;
var UpdatePassowrd_window$antd = window.antd,
  UpdatePassowrd_Button = UpdatePassowrd_window$antd.Button,
  UpdatePassowrd_Form = UpdatePassowrd_window$antd.Form,
  UpdatePassowrd_message = UpdatePassowrd_window$antd.message,
  UpdatePassowrd_Skeleton = UpdatePassowrd_window$antd.Skeleton,
  UpdatePassowrd_Row = UpdatePassowrd_window$antd.Row;
var UpdatePassowrd_ = wp.i18n.__;
var UpdatePassowrd_React = React,
  UpdatePassowrd_useState = UpdatePassowrd_React.useState;

function UpdatePassowrd() {
  var _useState = UpdatePassowrd_useState(false),
    _useState2 = UpdatePassowrd_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var _Form$useForm = UpdatePassowrd_Form.useForm(),
    _Form$useForm2 = UpdatePassowrd_slicedToArray(_Form$useForm, 1),
    form = _Form$useForm2[0];
  var _useSearchParams = useSearchParams(),
    _useSearchParams2 = UpdatePassowrd_slicedToArray(_useSearchParams, 1),
    searchParams = _useSearchParams2[0];
  var id = getValidId(searchParams.get("id")) || getValidId(UpdatePassowrd_authorsy === null || UpdatePassowrd_authorsy === void 0 ? void 0 : UpdatePassowrd_authorsy.current_user_id);
  var _useStateValue = useStateValue(),
    _useStateValue2 = UpdatePassowrd_slicedToArray(_useStateValue, 1),
    author = _useStateValue2[0].author;
  var authorData = author.author;

  /**
   * On finish method that can handle author create
   * @param {Object} values
   */
  var onFinish = /*#__PURE__*/function () {
    var _ref = UpdatePassowrd_asyncToGenerator(/*#__PURE__*/UpdatePassowrd_regenerator().m(function _callee(values) {
      var res;
      return UpdatePassowrd_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            setLoading(true);
            _context.n = 1;
            return updateAuthorApi({
              id: id,
              values: UpdatePassowrd_objectSpread(UpdatePassowrd_objectSpread({}, authorData), values)
            });
          case 1:
            res = _context.v;
            form.resetFields();
            setLoading(false);
            //reload page
            window.location.reload();
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function onFinish(_x) {
      return _ref.apply(this, arguments);
    };
  }();

  /**
   * On finish faild method that can handle author create faild
   * @param {Object} values
   */
  var onFinishFailed = function onFinishFailed(errorInfo) {
    UpdatePassowrd_message.error(errorInfo);
  };
  if (loading) {
    return /*#__PURE__*/React.createElement(UpdatePassowrd_Skeleton, {
      active: true
    });
  }
  return /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement(UpdatePassowrd_Form, {
    form: form,
    name: "author_update_password_form",
    layout: "vertical",
    autoComplete: "off",
    onFinish: onFinish,
    onFinishFailed: onFinishFailed
  }, /*#__PURE__*/React.createElement(components_PasswordInput, {
    labelCol: 24,
    label: UpdatePassowrd_("New password ", "authorsy"),
    name: "password",
    size: "small",
    rules: [{
      required: true,
      message: "New password is required!"
    }]
  }), /*#__PURE__*/React.createElement(components_PasswordInput, {
    name: "confirm",
    label: "Confirm Password",
    dependencies: ["password"],
    rules: [{
      required: true,
      message: "Please confirm your password!"
    }, function (_ref2) {
      var getFieldValue = _ref2.getFieldValue;
      return {
        validator: function validator(_, value) {
          if (!value || getFieldValue("password") === value) {
            return Promise.resolve();
          }
          return Promise.reject(new Error(UpdatePassowrd_("The two passwords that you entered do not match!", "authorsy")));
        }
      };
    }]
  }), /*#__PURE__*/React.createElement(UpdatePassowrd_Row, {
    justify: "end"
  }, /*#__PURE__*/React.createElement(UpdatePassowrd_Button, {
    type: "primary",
    htmlType: "submit",
    size: "large",
    loading: loading
  }, UpdatePassowrd_("Update Password", "authorsy")))));
}
/* harmony default export */ const author_UpdatePassowrd = (UpdatePassowrd);
;// ./assets/src/admin/pages/author/libs/icons.js
var icons = [{
  "label": "face angry1",
  "value": "ea-face-angry1"
}, {
  "label": "face dizzy1",
  "value": "ea-face-dizzy1"
}, {
  "label": "face flushed1",
  "value": "ea-face-flushed1"
}, {
  "label": "face frown open1",
  "value": "ea-face-frown-open1"
}, {
  "label": "face frown1",
  "value": "ea-face-frown1"
}, {
  "label": "face grimace1",
  "value": "ea-face-grimace1"
}, {
  "label": "face grin beam sweat1",
  "value": "ea-face-grin-beam-sweat1"
}, {
  "label": "face grin beam1",
  "value": "ea-face-grin-beam1"
}, {
  "label": "face grin hearts1",
  "value": "ea-face-grin-hearts1"
}, {
  "label": "face grin squint tears1",
  "value": "ea-face-grin-squint-tears1"
}, {
  "label": "face grin squint1",
  "value": "ea-face-grin-squint1"
}, {
  "label": "face grin stars1",
  "value": "ea-face-grin-stars1"
}, {
  "label": "face grin tears1",
  "value": "ea-face-grin-tears1"
}, {
  "label": "face grin tongue squint1",
  "value": "ea-face-grin-tongue-squint1"
}, {
  "label": "face grin tongue wink1",
  "value": "ea-face-grin-tongue-wink1"
}, {
  "label": "face grin tongue1",
  "value": "ea-face-grin-tongue1"
}, {
  "label": "face grin wide1",
  "value": "ea-face-grin-wide1"
}, {
  "label": "face grin wink1",
  "value": "ea-face-grin-wink1"
}, {
  "label": "face grin1",
  "value": "ea-face-grin1"
}, {
  "label": "face kiss beam1",
  "value": "ea-face-kiss-beam1"
}, {
  "label": "face kiss wink heart1",
  "value": "ea-face-kiss-wink-heart1"
}, {
  "label": "face kiss1",
  "value": "ea-face-kiss1"
}, {
  "label": "face laugh beam1",
  "value": "ea-face-laugh-beam1"
}, {
  "label": "face laugh squint1",
  "value": "ea-face-laugh-squint1"
}, {
  "label": "face laugh wink1",
  "value": "ea-face-laugh-wink1"
}, {
  "label": "face laugh1",
  "value": "ea-face-laugh1"
}, {
  "label": "face meh blank1",
  "value": "ea-face-meh-blank1"
}, {
  "label": "face meh1",
  "value": "ea-face-meh1"
}, {
  "label": "face rolling eyes1",
  "value": "ea-face-rolling-eyes1"
}, {
  "label": "face sad cry1",
  "value": "ea-face-sad-cry1"
}, {
  "label": "face sad tear1",
  "value": "ea-face-sad-tear1"
}, {
  "label": "face smile beam1",
  "value": "ea-face-smile-beam1"
}, {
  "label": "face smile wink1",
  "value": "ea-face-smile-wink1"
}, {
  "label": "face smile1",
  "value": "ea-face-smile1"
}, {
  "label": "face surprise1",
  "value": "ea-face-surprise1"
}, {
  "label": "face tired1",
  "value": "ea-face-tired1"
}, {
  "label": "hand peace1",
  "value": "ea-hand-peace1"
}, {
  "label": "hand point down",
  "value": "ea-hand-point-down"
}, {
  "label": "hand point up1",
  "value": "ea-hand-point-up1"
}, {
  "label": "hand pointer1",
  "value": "ea-hand-pointer1"
}, {
  "label": "hand1",
  "value": "ea-hand1"
}, {
  "label": "heart1",
  "value": "ea-heart1"
}, {
  "label": "thumbs down1",
  "value": "ea-thumbs-down1"
}, {
  "label": "thumbs up1",
  "value": "ea-thumbs-up1"
}, {
  "label": "check",
  "value": "ea-check"
}, {
  "label": "face angry",
  "value": "ea-face-angry"
}, {
  "label": "face dizzy",
  "value": "ea-face-dizzy"
}, {
  "label": "face flushed",
  "value": "ea-face-flushed"
}, {
  "label": "face frown open",
  "value": "ea-face-frown-open"
}, {
  "label": "face frown",
  "value": "ea-face-frown"
}, {
  "label": "face grimace",
  "value": "ea-face-grimace"
}, {
  "label": "face grin beam sweat",
  "value": "ea-face-grin-beam-sweat"
}, {
  "label": "face grin beam",
  "value": "ea-face-grin-beam"
}, {
  "label": "face grin hearts",
  "value": "ea-face-grin-hearts"
}, {
  "label": "face grin squint tears",
  "value": "ea-face-grin-squint-tears"
}, {
  "label": "face grin squint",
  "value": "ea-face-grin-squint"
}, {
  "label": "face grin stars",
  "value": "ea-face-grin-stars"
}, {
  "label": "face grin tears",
  "value": "ea-face-grin-tears"
}, {
  "label": "face grin tongue squint",
  "value": "ea-face-grin-tongue-squint"
}, {
  "label": "face grin tongue wink",
  "value": "ea-face-grin-tongue-wink"
}, {
  "label": "face grin tongue",
  "value": "ea-face-grin-tongue"
}, {
  "label": "face grin wide",
  "value": "ea-face-grin-wide"
}, {
  "label": "face grin wink",
  "value": "ea-face-grin-wink"
}, {
  "label": "face grin",
  "value": "ea-face-grin"
}, {
  "label": "face kiss beam",
  "value": "ea-face-kiss-beam"
}, {
  "label": "face kiss wink heart",
  "value": "ea-face-kiss-wink-heart"
}, {
  "label": "face kiss",
  "value": "ea-face-kiss"
}, {
  "label": "face laugh beam",
  "value": "ea-face-laugh-beam"
}, {
  "label": "face laugh squint",
  "value": "ea-face-laugh-squint"
}, {
  "label": "face laugh wink",
  "value": "ea-face-laugh-wink"
}, {
  "label": "face laugh",
  "value": "ea-face-laugh"
}, {
  "label": "face meh blank",
  "value": "ea-face-meh-blank"
}, {
  "label": "face meh",
  "value": "ea-face-meh"
}, {
  "label": "face rolling eyes",
  "value": "ea-face-rolling-eyes"
}, {
  "label": "face sad cry",
  "value": "ea-face-sad-cry"
}, {
  "label": "face sad tear",
  "value": "ea-face-sad-tear"
}, {
  "label": "face smile beam",
  "value": "ea-face-smile-beam"
}, {
  "label": "face smile wink",
  "value": "ea-face-smile-wink"
}, {
  "label": "face smile",
  "value": "ea-face-smile"
}, {
  "label": "face surprise",
  "value": "ea-face-surprise"
}, {
  "label": "face tired",
  "value": "ea-face-tired"
}, {
  "label": "hand dots",
  "value": "ea-hand-dots"
}, {
  "label": "hand fist",
  "value": "ea-hand-fist"
}, {
  "label": "hand holding dollar",
  "value": "ea-hand-holding-dollar"
}, {
  "label": "hand holding droplet",
  "value": "ea-hand-holding-droplet"
}, {
  "label": "hand holding hand",
  "value": "ea-hand-holding-hand"
}, {
  "label": "hand holding heart",
  "value": "ea-hand-holding-heart"
}, {
  "label": "hand holding medical",
  "value": "ea-hand-holding-medical"
}, {
  "label": "hand holding",
  "value": "ea-hand-holding"
}, {
  "label": "hand lizard",
  "value": "ea-hand-lizard"
}, {
  "label": "hand middle finger",
  "value": "ea-hand-middle-finger"
}, {
  "label": "hand peace",
  "value": "ea-hand-peace"
}, {
  "label": "hand point up",
  "value": "ea-hand-point-up"
}, {
  "label": "hand pointer",
  "value": "ea-hand-pointer"
}, {
  "label": "hand scissors",
  "value": "ea-hand-scissors"
}, {
  "label": "hand sparkles",
  "value": "ea-hand-sparkles"
}, {
  "label": "hand spock",
  "value": "ea-hand-spock"
}, {
  "label": "hand",
  "value": "ea-hand"
}, {
  "label": "heart circle bolt",
  "value": "ea-heart-circle-bolt"
}, {
  "label": "heart circle check",
  "value": "ea-heart-circle-check"
}, {
  "label": "heart circle exclamation",
  "value": "ea-heart-circle-exclamation"
}, {
  "label": "heart circle minus",
  "value": "ea-heart-circle-minus"
}, {
  "label": "heart circle plus",
  "value": "ea-heart-circle-plus"
}, {
  "label": "heart circle xmark",
  "value": "ea-heart-circle-xmark"
}, {
  "label": "heart crack",
  "value": "ea-heart-crack"
}, {
  "label": "heart pulse",
  "value": "ea-heart-pulse"
}, {
  "label": "heart",
  "value": "ea-heart"
}, {
  "label": "thumbs down",
  "value": "ea-thumbs-down"
}, {
  "label": "thumbs up",
  "value": "ea-thumbs-up"
}, {
  "label": "square x twitter",
  "value": "ea-square-x-twitter"
}, {
  "label": "x twitter",
  "value": "ea-x-twitter"
}, {
  "label": "px",
  "value": "ea-px"
}, {
  "label": "accessible icon",
  "value": "ea-accessible-icon"
}, {
  "label": "accusoft",
  "value": "ea-accusoft"
}, {
  "label": "acquisitions incorporated",
  "value": "ea-acquisitions-incorporated"
}, {
  "label": "adn",
  "value": "ea-adn"
}, {
  "label": "adversal",
  "value": "ea-adversal"
}, {
  "label": "affiliatetheme",
  "value": "ea-affiliatetheme"
}, {
  "label": "airbnb",
  "value": "ea-airbnb"
}, {
  "label": "algolia",
  "value": "ea-algolia"
}, {
  "label": "alipay",
  "value": "ea-alipay"
}, {
  "label": "amazon pay",
  "value": "ea-amazon-pay"
}, {
  "label": "amazon",
  "value": "ea-amazon"
}, {
  "label": "amilia",
  "value": "ea-amilia"
}, {
  "label": "android",
  "value": "ea-android"
}, {
  "label": "angellist",
  "value": "ea-angellist"
}, {
  "label": "angrycreative",
  "value": "ea-angrycreative"
}, {
  "label": "angular",
  "value": "ea-angular"
}, {
  "label": "app store ios",
  "value": "ea-app-store-ios"
}, {
  "label": "app store",
  "value": "ea-app-store"
}, {
  "label": "apper",
  "value": "ea-apper"
}, {
  "label": "apple pay",
  "value": "ea-apple-pay"
}, {
  "label": "apple",
  "value": "ea-apple"
}, {
  "label": "artstation",
  "value": "ea-artstation"
}, {
  "label": "asymmetrik",
  "value": "ea-asymmetrik"
}, {
  "label": "atlassian",
  "value": "ea-atlassian"
}, {
  "label": "audible",
  "value": "ea-audible"
}, {
  "label": "autoprefixer",
  "value": "ea-autoprefixer"
}, {
  "label": "avianex",
  "value": "ea-avianex"
}, {
  "label": "aviato",
  "value": "ea-aviato"
}, {
  "label": "aws",
  "value": "ea-aws"
}, {
  "label": "bandcamp",
  "value": "ea-bandcamp"
}, {
  "label": "battle net",
  "value": "ea-battle-net"
}, {
  "label": "behance square",
  "value": "ea-behance-square"
}, {
  "label": "behance",
  "value": "ea-behance"
}, {
  "label": "bimobject",
  "value": "ea-bimobject"
}, {
  "label": "bitbucket",
  "value": "ea-bitbucket"
}, {
  "label": "bitcoin",
  "value": "ea-bitcoin"
}, {
  "label": "bity",
  "value": "ea-bity"
}, {
  "label": "black tie",
  "value": "ea-black-tie"
}, {
  "label": "blackberry",
  "value": "ea-blackberry"
}, {
  "label": "blogger b",
  "value": "ea-blogger-b"
}, {
  "label": "blogger",
  "value": "ea-blogger"
}, {
  "label": "bluetooth b",
  "value": "ea-bluetooth-b"
}, {
  "label": "bluetooth",
  "value": "ea-bluetooth"
}, {
  "label": "bootstrap",
  "value": "ea-bootstrap"
}, {
  "label": "btc",
  "value": "ea-btc"
}, {
  "label": "buffer",
  "value": "ea-buffer"
}, {
  "label": "buromobelexperte",
  "value": "ea-buromobelexperte"
}, {
  "label": "buy n large",
  "value": "ea-buy-n-large"
}, {
  "label": "buysellads",
  "value": "ea-buysellads"
}, {
  "label": "canadian maple leaf",
  "value": "ea-canadian-maple-leaf"
}, {
  "label": "cc amazon pay",
  "value": "ea-cc-amazon-pay"
}, {
  "label": "cc amex",
  "value": "ea-cc-amex"
}, {
  "label": "cc apple pay",
  "value": "ea-cc-apple-pay"
}, {
  "label": "cc diners club",
  "value": "ea-cc-diners-club"
}, {
  "label": "cc discover",
  "value": "ea-cc-discover"
}, {
  "label": "cc jcb",
  "value": "ea-cc-jcb"
}, {
  "label": "cc mastercard",
  "value": "ea-cc-mastercard"
}, {
  "label": "cc paypal",
  "value": "ea-cc-paypal"
}, {
  "label": "cc stripe",
  "value": "ea-cc-stripe"
}, {
  "label": "cc visa",
  "value": "ea-cc-visa"
}, {
  "label": "centercode",
  "value": "ea-centercode"
}, {
  "label": "centos",
  "value": "ea-centos"
}, {
  "label": "chrome",
  "value": "ea-chrome"
}, {
  "label": "chromecast",
  "value": "ea-chromecast"
}, {
  "label": "cloudflare",
  "value": "ea-cloudflare"
}, {
  "label": "cloudscale",
  "value": "ea-cloudscale"
}, {
  "label": "cloudsmith",
  "value": "ea-cloudsmith"
}, {
  "label": "cloudversify",
  "value": "ea-cloudversify"
}, {
  "label": "codepen",
  "value": "ea-codepen"
}, {
  "label": "codiepie",
  "value": "ea-codiepie"
}, {
  "label": "confluence",
  "value": "ea-confluence"
}, {
  "label": "connectdevelop",
  "value": "ea-connectdevelop"
}, {
  "label": "contao",
  "value": "ea-contao"
}, {
  "label": "cotton bureau",
  "value": "ea-cotton-bureau"
}, {
  "label": "cpanel",
  "value": "ea-cpanel"
}, {
  "label": "creative commons by",
  "value": "ea-creative-commons-by"
}, {
  "label": "creative commons nc eu",
  "value": "ea-creative-commons-nc-eu"
}, {
  "label": "creative commons nc jp",
  "value": "ea-creative-commons-nc-jp"
}, {
  "label": "creative commons nc",
  "value": "ea-creative-commons-nc"
}, {
  "label": "creative commons nd",
  "value": "ea-creative-commons-nd"
}, {
  "label": "creative commons pd alt",
  "value": "ea-creative-commons-pd-alt"
}, {
  "label": "creative commons pd",
  "value": "ea-creative-commons-pd"
}, {
  "label": "creative commons remix",
  "value": "ea-creative-commons-remix"
}, {
  "label": "creative commons sa",
  "value": "ea-creative-commons-sa"
}, {
  "label": "creative commons sampling plus",
  "value": "ea-creative-commons-sampling-plus"
}, {
  "label": "creative commons sampling",
  "value": "ea-creative-commons-sampling"
}, {
  "label": "creative commons share",
  "value": "ea-creative-commons-share"
}, {
  "label": "creative commons zero",
  "value": "ea-creative-commons-zero"
}, {
  "label": "creative commons",
  "value": "ea-creative-commons"
}, {
  "label": "critical role",
  "value": "ea-critical-role"
}, {
  "label": "css3 alt",
  "value": "ea-css3-alt"
}, {
  "label": "css3",
  "value": "ea-css3"
}, {
  "label": "cuttlefish",
  "value": "ea-cuttlefish"
}, {
  "label": "d and d beyond",
  "value": "ea-d-and-d-beyond"
}, {
  "label": "d and d",
  "value": "ea-d-and-d"
}, {
  "label": "dailymotion",
  "value": "ea-dailymotion"
}, {
  "label": "dashcube",
  "value": "ea-dashcube"
}, {
  "label": "deezer",
  "value": "ea-deezer"
}, {
  "label": "delicious",
  "value": "ea-delicious"
}, {
  "label": "deploydog",
  "value": "ea-deploydog"
}, {
  "label": "deskpro",
  "value": "ea-deskpro"
}, {
  "label": "dev",
  "value": "ea-dev"
}, {
  "label": "deviantart",
  "value": "ea-deviantart"
}, {
  "label": "dhl",
  "value": "ea-dhl"
}, {
  "label": "diaspora",
  "value": "ea-diaspora"
}, {
  "label": "digg",
  "value": "ea-digg"
}, {
  "label": "digital ocean",
  "value": "ea-digital-ocean"
}, {
  "label": "discord",
  "value": "ea-discord"
}, {
  "label": "discourse",
  "value": "ea-discourse"
}, {
  "label": "dochub",
  "value": "ea-dochub"
}, {
  "label": "docker",
  "value": "ea-docker"
}, {
  "label": "draft2digital",
  "value": "ea-draft2digital"
}, {
  "label": "dribbble square",
  "value": "ea-dribbble-square"
}, {
  "label": "dribbble",
  "value": "ea-dribbble"
}, {
  "label": "dropbox",
  "value": "ea-dropbox"
}, {
  "label": "drupal",
  "value": "ea-drupal"
}, {
  "label": "dyalog",
  "value": "ea-dyalog"
}, {
  "label": "earlybirds",
  "value": "ea-earlybirds"
}, {
  "label": "ebay",
  "value": "ea-ebay"
}, {
  "label": "edge legacy",
  "value": "ea-edge-legacy"
}, {
  "label": "edge",
  "value": "ea-edge"
}, {
  "label": "elementor",
  "value": "ea-elementor"
}, {
  "label": "ello",
  "value": "ea-ello"
}, {
  "label": "ember",
  "value": "ea-ember"
}, {
  "label": "empire",
  "value": "ea-empire"
}, {
  "label": "envira",
  "value": "ea-envira"
}, {
  "label": "erlang",
  "value": "ea-erlang"
}, {
  "label": "ethereum",
  "value": "ea-ethereum"
}, {
  "label": "etsy",
  "value": "ea-etsy"
}, {
  "label": "evernote",
  "value": "ea-evernote"
}, {
  "label": "expeditedssl",
  "value": "ea-expeditedssl"
}, {
  "label": "facebook f",
  "value": "ea-facebook-f"
}, {
  "label": "facebook messenger",
  "value": "ea-facebook-messenger"
}, {
  "label": "facebook square",
  "value": "ea-facebook-square"
}, {
  "label": "facebook",
  "value": "ea-facebook"
}, {
  "label": "fantasy flight games",
  "value": "ea-fantasy-flight-games"
}, {
  "label": "fedex",
  "value": "ea-fedex"
}, {
  "label": "fedora",
  "value": "ea-fedora"
}, {
  "label": "figma",
  "value": "ea-figma"
}, {
  "label": "firefox browser",
  "value": "ea-firefox-browser"
}, {
  "label": "firefox",
  "value": "ea-firefox"
}, {
  "label": "first order alt",
  "value": "ea-first-order-alt"
}, {
  "label": "first order",
  "value": "ea-first-order"
}, {
  "label": "firstdraft",
  "value": "ea-firstdraft"
}, {
  "label": "flickr",
  "value": "ea-flickr"
}, {
  "label": "flipboard",
  "value": "ea-flipboard"
}, {
  "label": "fly",
  "value": "ea-fly"
}, {
  "label": "font awesome alt",
  "value": "ea-font-awesome-alt"
}, {
  "label": "font awesome flag",
  "value": "ea-font-awesome-flag"
}, {
  "label": "font awesome logo full",
  "value": "ea-font-awesome-logo-full"
}, {
  "label": "font awesome",
  "value": "ea-font-awesome"
}, {
  "label": "fonticons fi",
  "value": "ea-fonticons-fi"
}, {
  "label": "fonticons",
  "value": "ea-fonticons"
}, {
  "label": "fort awesome alt",
  "value": "ea-fort-awesome-alt"
}, {
  "label": "fort awesome",
  "value": "ea-fort-awesome"
}, {
  "label": "forumbee",
  "value": "ea-forumbee"
}, {
  "label": "foursquare",
  "value": "ea-foursquare"
}, {
  "label": "free code camp",
  "value": "ea-free-code-camp"
}, {
  "label": "freebsd",
  "value": "ea-freebsd"
}, {
  "label": "fulcrum",
  "value": "ea-fulcrum"
}, {
  "label": "galactic republic",
  "value": "ea-galactic-republic"
}, {
  "label": "galactic senate",
  "value": "ea-galactic-senate"
}, {
  "label": "get pocket",
  "value": "ea-get-pocket"
}, {
  "label": "gg circle",
  "value": "ea-gg-circle"
}, {
  "label": "gg",
  "value": "ea-gg"
}, {
  "label": "git alt",
  "value": "ea-git-alt"
}, {
  "label": "git square",
  "value": "ea-git-square"
}, {
  "label": "git",
  "value": "ea-git"
}, {
  "label": "github alt",
  "value": "ea-github-alt"
}, {
  "label": "github square",
  "value": "ea-github-square"
}, {
  "label": "github",
  "value": "ea-github"
}, {
  "label": "gitkraken",
  "value": "ea-gitkraken"
}, {
  "label": "gitlab",
  "value": "ea-gitlab"
}, {
  "label": "gitter",
  "value": "ea-gitter"
}, {
  "label": "glide g",
  "value": "ea-glide-g"
}, {
  "label": "glide",
  "value": "ea-glide"
}, {
  "label": "gofore",
  "value": "ea-gofore"
}, {
  "label": "goodreads g",
  "value": "ea-goodreads-g"
}, {
  "label": "goodreads",
  "value": "ea-goodreads"
}, {
  "label": "google drive",
  "value": "ea-google-drive"
}, {
  "label": "google pay",
  "value": "ea-google-pay"
}, {
  "label": "google play",
  "value": "ea-google-play"
}, {
  "label": "google plus g",
  "value": "ea-google-plus-g"
}, {
  "label": "google plus square",
  "value": "ea-google-plus-square"
}, {
  "label": "google plus",
  "value": "ea-google-plus"
}, {
  "label": "google wallet",
  "value": "ea-google-wallet"
}, {
  "label": "google",
  "value": "ea-google"
}, {
  "label": "gratipay",
  "value": "ea-gratipay"
}, {
  "label": "grav",
  "value": "ea-grav"
}, {
  "label": "gripfire",
  "value": "ea-gripfire"
}, {
  "label": "grunt",
  "value": "ea-grunt"
}, {
  "label": "guilded",
  "value": "ea-guilded"
}, {
  "label": "gulp",
  "value": "ea-gulp"
}, {
  "label": "hacker news square",
  "value": "ea-hacker-news-square"
}, {
  "label": "hacker news",
  "value": "ea-hacker-news"
}, {
  "label": "hackerrank",
  "value": "ea-hackerrank"
}, {
  "label": "hips",
  "value": "ea-hips"
}, {
  "label": "hire a helper",
  "value": "ea-hire-a-helper"
}, {
  "label": "hive",
  "value": "ea-hive"
}, {
  "label": "hooli",
  "value": "ea-hooli"
}, {
  "label": "hornbill",
  "value": "ea-hornbill"
}, {
  "label": "hotjar",
  "value": "ea-hotjar"
}, {
  "label": "houzz",
  "value": "ea-houzz"
}, {
  "label": "html5",
  "value": "ea-html5"
}, {
  "label": "hubspot",
  "value": "ea-hubspot"
}, {
  "label": "ideal",
  "value": "ea-ideal"
}, {
  "label": "imdb",
  "value": "ea-imdb"
}, {
  "label": "innosoft",
  "value": "ea-innosoft"
}, {
  "label": "instagram square",
  "value": "ea-instagram-square"
}, {
  "label": "instagram",
  "value": "ea-instagram"
}, {
  "label": "instalod",
  "value": "ea-instalod"
}, {
  "label": "intercom",
  "value": "ea-intercom"
}, {
  "label": "internet explorer",
  "value": "ea-internet-explorer"
}, {
  "label": "invision",
  "value": "ea-invision"
}, {
  "label": "ioxhost",
  "value": "ea-ioxhost"
}, {
  "label": "itch io",
  "value": "ea-itch-io"
}, {
  "label": "itunes note",
  "value": "ea-itunes-note"
}, {
  "label": "itunes",
  "value": "ea-itunes"
}, {
  "label": "java",
  "value": "ea-java"
}, {
  "label": "jedi order",
  "value": "ea-jedi-order"
}, {
  "label": "jenkins",
  "value": "ea-jenkins"
}, {
  "label": "jira",
  "value": "ea-jira"
}, {
  "label": "joget",
  "value": "ea-joget"
}, {
  "label": "joomla",
  "value": "ea-joomla"
}, {
  "label": "js square",
  "value": "ea-js-square"
}, {
  "label": "js",
  "value": "ea-js"
}, {
  "label": "jsfiddle",
  "value": "ea-jsfiddle"
}, {
  "label": "kaggle",
  "value": "ea-kaggle"
}, {
  "label": "keybase",
  "value": "ea-keybase"
}, {
  "label": "keycdn",
  "value": "ea-keycdn"
}, {
  "label": "kickstarter k",
  "value": "ea-kickstarter-k"
}, {
  "label": "kickstarter",
  "value": "ea-kickstarter"
}, {
  "label": "korvue",
  "value": "ea-korvue"
}, {
  "label": "laravel",
  "value": "ea-laravel"
}, {
  "label": "lastfm square",
  "value": "ea-lastfm-square"
}, {
  "label": "lastfm",
  "value": "ea-lastfm"
}, {
  "label": "leanpub",
  "value": "ea-leanpub"
}, {
  "label": "less",
  "value": "ea-less"
}, {
  "label": "line",
  "value": "ea-line"
}, {
  "label": "linkedin in",
  "value": "ea-linkedin-in"
}, {
  "label": "linkedin",
  "value": "ea-linkedin"
}, {
  "label": "linode",
  "value": "ea-linode"
}, {
  "label": "linux",
  "value": "ea-linux"
}, {
  "label": "lyft",
  "value": "ea-lyft"
}, {
  "label": "magento",
  "value": "ea-magento"
}, {
  "label": "mailchimp",
  "value": "ea-mailchimp"
}, {
  "label": "mandalorian",
  "value": "ea-mandalorian"
}, {
  "label": "markdown",
  "value": "ea-markdown"
}, {
  "label": "mastodon",
  "value": "ea-mastodon"
}, {
  "label": "maxcdn",
  "value": "ea-maxcdn"
}, {
  "label": "mdb",
  "value": "ea-mdb"
}, {
  "label": "medapps",
  "value": "ea-medapps"
}, {
  "label": "medium m",
  "value": "ea-medium-m"
}, {
  "label": "medium",
  "value": "ea-medium"
}, {
  "label": "medrt",
  "value": "ea-medrt"
}, {
  "label": "meetup",
  "value": "ea-meetup"
}, {
  "label": "megaport",
  "value": "ea-megaport"
}, {
  "label": "mendeley",
  "value": "ea-mendeley"
}, {
  "label": "microblog",
  "value": "ea-microblog"
}, {
  "label": "microsoft",
  "value": "ea-microsoft"
}, {
  "label": "mix",
  "value": "ea-mix"
}, {
  "label": "mixcloud",
  "value": "ea-mixcloud"
}, {
  "label": "mixer",
  "value": "ea-mixer"
}, {
  "label": "mizuni",
  "value": "ea-mizuni"
}, {
  "label": "modx",
  "value": "ea-modx"
}, {
  "label": "monero",
  "value": "ea-monero"
}, {
  "label": "napster",
  "value": "ea-napster"
}, {
  "label": "neos",
  "value": "ea-neos"
}, {
  "label": "nimblr",
  "value": "ea-nimblr"
}, {
  "label": "node js",
  "value": "ea-node-js"
}, {
  "label": "node",
  "value": "ea-node"
}, {
  "label": "npm",
  "value": "ea-npm"
}, {
  "label": "ns8",
  "value": "ea-ns8"
}, {
  "label": "nutritionix",
  "value": "ea-nutritionix"
}, {
  "label": "octopus deploy",
  "value": "ea-octopus-deploy"
}, {
  "label": "odnoklassniki square",
  "value": "ea-odnoklassniki-square"
}, {
  "label": "odnoklassniki",
  "value": "ea-odnoklassniki"
}, {
  "label": "old republic",
  "value": "ea-old-republic"
}, {
  "label": "opencart",
  "value": "ea-opencart"
}, {
  "label": "openid",
  "value": "ea-openid"
}, {
  "label": "opera",
  "value": "ea-opera"
}, {
  "label": "optin monster",
  "value": "ea-optin-monster"
}, {
  "label": "orcid",
  "value": "ea-orcid"
}, {
  "label": "osi",
  "value": "ea-osi"
}, {
  "label": "page4",
  "value": "ea-page4"
}, {
  "label": "pagelines",
  "value": "ea-pagelines"
}, {
  "label": "palfed",
  "value": "ea-palfed"
}, {
  "label": "patreon",
  "value": "ea-patreon"
}, {
  "label": "paypal",
  "value": "ea-paypal"
}, {
  "label": "penny arcade",
  "value": "ea-penny-arcade"
}, {
  "label": "perbyte",
  "value": "ea-perbyte"
}, {
  "label": "periscope",
  "value": "ea-periscope"
}, {
  "label": "phabricator",
  "value": "ea-phabricator"
}, {
  "label": "phoenix framework",
  "value": "ea-phoenix-framework"
}, {
  "label": "phoenix squadron",
  "value": "ea-phoenix-squadron"
}, {
  "label": "php",
  "value": "ea-php"
}, {
  "label": "pied piper alt",
  "value": "ea-pied-piper-alt"
}, {
  "label": "pied piper hat",
  "value": "ea-pied-piper-hat"
}, {
  "label": "pied piper pp",
  "value": "ea-pied-piper-pp"
}, {
  "label": "pied piper square",
  "value": "ea-pied-piper-square"
}, {
  "label": "pied piper",
  "value": "ea-pied-piper"
}, {
  "label": "pinterest p",
  "value": "ea-pinterest-p"
}, {
  "label": "pinterest square",
  "value": "ea-pinterest-square"
}, {
  "label": "pinterest",
  "value": "ea-pinterest"
}, {
  "label": "playstation",
  "value": "ea-playstation"
}, {
  "label": "product hunt",
  "value": "ea-product-hunt"
}, {
  "label": "pushed",
  "value": "ea-pushed"
}, {
  "label": "python",
  "value": "ea-python"
}, {
  "label": "qq",
  "value": "ea-qq"
}, {
  "label": "quinscape",
  "value": "ea-quinscape"
}, {
  "label": "quora",
  "value": "ea-quora"
}, {
  "label": "r project",
  "value": "ea-r-project"
}, {
  "label": "raspberry pi",
  "value": "ea-raspberry-pi"
}, {
  "label": "ravelry",
  "value": "ea-ravelry"
}, {
  "label": "react",
  "value": "ea-react"
}, {
  "label": "reacteurope",
  "value": "ea-reacteurope"
}, {
  "label": "readme",
  "value": "ea-readme"
}, {
  "label": "rebel",
  "value": "ea-rebel"
}, {
  "label": "red river",
  "value": "ea-red-river"
}, {
  "label": "reddit alien",
  "value": "ea-reddit-alien"
}, {
  "label": "reddit square",
  "value": "ea-reddit-square"
}, {
  "label": "reddit",
  "value": "ea-reddit"
}, {
  "label": "redhat",
  "value": "ea-redhat"
}, {
  "label": "renren",
  "value": "ea-renren"
}, {
  "label": "replyd",
  "value": "ea-replyd"
}, {
  "label": "researchgate",
  "value": "ea-researchgate"
}, {
  "label": "resolving",
  "value": "ea-resolving"
}, {
  "label": "rev",
  "value": "ea-rev"
}, {
  "label": "rocketchat",
  "value": "ea-rocketchat"
}, {
  "label": "rockrms",
  "value": "ea-rockrms"
}, {
  "label": "rust",
  "value": "ea-rust"
}, {
  "label": "safari",
  "value": "ea-safari"
}, {
  "label": "salesforce",
  "value": "ea-salesforce"
}, {
  "label": "sass",
  "value": "ea-sass"
}, {
  "label": "schlix",
  "value": "ea-schlix"
}, {
  "label": "scribd",
  "value": "ea-scribd"
}, {
  "label": "searchengin",
  "value": "ea-searchengin"
}, {
  "label": "sellcast",
  "value": "ea-sellcast"
}, {
  "label": "sellsy",
  "value": "ea-sellsy"
}, {
  "label": "servicestack",
  "value": "ea-servicestack"
}, {
  "label": "shirtsinbulk",
  "value": "ea-shirtsinbulk"
}, {
  "label": "shopify",
  "value": "ea-shopify"
}, {
  "label": "shopware",
  "value": "ea-shopware"
}, {
  "label": "simplybuilt",
  "value": "ea-simplybuilt"
}, {
  "label": "sistrix",
  "value": "ea-sistrix"
}, {
  "label": "sith",
  "value": "ea-sith"
}, {
  "label": "sketch",
  "value": "ea-sketch"
}, {
  "label": "skyatlas",
  "value": "ea-skyatlas"
}, {
  "label": "skype",
  "value": "ea-skype"
}, {
  "label": "slack hash",
  "value": "ea-slack-hash"
}, {
  "label": "slack",
  "value": "ea-slack"
}, {
  "label": "slideshare",
  "value": "ea-slideshare"
}, {
  "label": "snapchat ghost",
  "value": "ea-snapchat-ghost"
}, {
  "label": "snapchat square",
  "value": "ea-snapchat-square"
}, {
  "label": "snapchat",
  "value": "ea-snapchat"
}, {
  "label": "soundcloud",
  "value": "ea-soundcloud"
}, {
  "label": "sourcetree",
  "value": "ea-sourcetree"
}, {
  "label": "speakap",
  "value": "ea-speakap"
}, {
  "label": "speaker deck",
  "value": "ea-speaker-deck"
}, {
  "label": "spotify",
  "value": "ea-spotify"
}, {
  "label": "squarespace",
  "value": "ea-squarespace"
}, {
  "label": "stack exchange",
  "value": "ea-stack-exchange"
}, {
  "label": "stack overflow",
  "value": "ea-stack-overflow"
}, {
  "label": "stackpath",
  "value": "ea-stackpath"
}, {
  "label": "staylinked",
  "value": "ea-staylinked"
}, {
  "label": "steam square",
  "value": "ea-steam-square"
}, {
  "label": "steam symbol",
  "value": "ea-steam-symbol"
}, {
  "label": "steam",
  "value": "ea-steam"
}, {
  "label": "sticker mule",
  "value": "ea-sticker-mule"
}, {
  "label": "strava",
  "value": "ea-strava"
}, {
  "label": "stripe s",
  "value": "ea-stripe-s"
}, {
  "label": "stripe",
  "value": "ea-stripe"
}, {
  "label": "studiovinari",
  "value": "ea-studiovinari"
}, {
  "label": "stumbleupon circle",
  "value": "ea-stumbleupon-circle"
}, {
  "label": "stumbleupon",
  "value": "ea-stumbleupon"
}, {
  "label": "superpowers",
  "value": "ea-superpowers"
}, {
  "label": "supple",
  "value": "ea-supple"
}, {
  "label": "suse",
  "value": "ea-suse"
}, {
  "label": "swift",
  "value": "ea-swift"
}, {
  "label": "symfony",
  "value": "ea-symfony"
}, {
  "label": "teamspeak",
  "value": "ea-teamspeak"
}, {
  "label": "telegram plane",
  "value": "ea-telegram-plane"
}, {
  "label": "telegram",
  "value": "ea-telegram"
}, {
  "label": "tencent weibo",
  "value": "ea-tencent-weibo"
}, {
  "label": "the red yeti",
  "value": "ea-the-red-yeti"
}, {
  "label": "themeco",
  "value": "ea-themeco"
}, {
  "label": "themeisle",
  "value": "ea-themeisle"
}, {
  "label": "think peaks",
  "value": "ea-think-peaks"
}, {
  "label": "tiktok",
  "value": "ea-tiktok"
}, {
  "label": "trade federation",
  "value": "ea-trade-federation"
}, {
  "label": "trello",
  "value": "ea-trello"
}, {
  "label": "tumblr square",
  "value": "ea-tumblr-square"
}, {
  "label": "tumblr",
  "value": "ea-tumblr"
}, {
  "label": "twitch",
  "value": "ea-twitch"
}, {
  "label": "twitter square",
  "value": "ea-twitter-square"
}, {
  "label": "twitter",
  "value": "ea-twitter"
}, {
  "label": "typo3",
  "value": "ea-typo3"
}, {
  "label": "uber",
  "value": "ea-uber"
}, {
  "label": "ubuntu",
  "value": "ea-ubuntu"
}, {
  "label": "uikit",
  "value": "ea-uikit"
}, {
  "label": "umbraco",
  "value": "ea-umbraco"
}, {
  "label": "uncharted",
  "value": "ea-uncharted"
}, {
  "label": "uniregistry",
  "value": "ea-uniregistry"
}, {
  "label": "unity",
  "value": "ea-unity"
}, {
  "label": "unsplash",
  "value": "ea-unsplash"
}, {
  "label": "untappd",
  "value": "ea-untappd"
}, {
  "label": "ups",
  "value": "ea-ups"
}, {
  "label": "usb",
  "value": "ea-usb"
}, {
  "label": "usps",
  "value": "ea-usps"
}, {
  "label": "ussunnah",
  "value": "ea-ussunnah"
}, {
  "label": "vaadin",
  "value": "ea-vaadin"
}, {
  "label": "viacoin",
  "value": "ea-viacoin"
}, {
  "label": "viadeo square",
  "value": "ea-viadeo-square"
}, {
  "label": "viadeo",
  "value": "ea-viadeo"
}, {
  "label": "viber",
  "value": "ea-viber"
}, {
  "label": "vimeo square",
  "value": "ea-vimeo-square"
}, {
  "label": "vimeo v",
  "value": "ea-vimeo-v"
}, {
  "label": "vimeo",
  "value": "ea-vimeo"
}, {
  "label": "vine",
  "value": "ea-vine"
}, {
  "label": "vk",
  "value": "ea-vk"
}, {
  "label": "vnv",
  "value": "ea-vnv"
}, {
  "label": "vuejs",
  "value": "ea-vuejs"
}, {
  "label": "watchman monitoring",
  "value": "ea-watchman-monitoring"
}, {
  "label": "waze",
  "value": "ea-waze"
}, {
  "label": "weebly",
  "value": "ea-weebly"
}, {
  "label": "weibo",
  "value": "ea-weibo"
}, {
  "label": "weixin",
  "value": "ea-weixin"
}, {
  "label": "whatsapp square",
  "value": "ea-whatsapp-square"
}, {
  "label": "whatsapp",
  "value": "ea-whatsapp"
}, {
  "label": "whmcs",
  "value": "ea-whmcs"
}, {
  "label": "wikipedia w",
  "value": "ea-wikipedia-w"
}, {
  "label": "windows",
  "value": "ea-windows"
}, {
  "label": "wix",
  "value": "ea-wix"
}, {
  "label": "wizards of the coast",
  "value": "ea-wizards-of-the-coast"
}, {
  "label": "wodu",
  "value": "ea-wodu"
}, {
  "label": "wolf pack battalion",
  "value": "ea-wolf-pack-battalion"
}, {
  "label": "wordpress simple",
  "value": "ea-wordpress-simple"
}, {
  "label": "wordpress",
  "value": "ea-wordpress"
}, {
  "label": "wpbeginner",
  "value": "ea-wpbeginner"
}, {
  "label": "wpexplorer",
  "value": "ea-wpexplorer"
}, {
  "label": "wpforms",
  "value": "ea-wpforms"
}, {
  "label": "wpressr",
  "value": "ea-wpressr"
}, {
  "label": "xbox",
  "value": "ea-xbox"
}, {
  "label": "xing square",
  "value": "ea-xing-square"
}, {
  "label": "xing",
  "value": "ea-xing"
}, {
  "label": "y combinator",
  "value": "ea-y-combinator"
}, {
  "label": "yahoo",
  "value": "ea-yahoo"
}, {
  "label": "yammer",
  "value": "ea-yammer"
}, {
  "label": "yandex international",
  "value": "ea-yandex-international"
}, {
  "label": "yandex",
  "value": "ea-yandex"
}, {
  "label": "yarn",
  "value": "ea-yarn"
}, {
  "label": "yelp",
  "value": "ea-yelp"
}, {
  "label": "yoast",
  "value": "ea-yoast"
}, {
  "label": "youtube square",
  "value": "ea-youtube-square"
}, {
  "label": "youtube",
  "value": "ea-youtube"
}, {
  "label": "zhihu",
  "value": "ea-zhihu"
}];
;// ./assets/src/admin/pages/author/SocialFormModal.js
function SocialFormModal_typeof(o) { "@babel/helpers - typeof"; return SocialFormModal_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, SocialFormModal_typeof(o); }
function SocialFormModal_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function SocialFormModal_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? SocialFormModal_ownKeys(Object(t), !0).forEach(function (r) { SocialFormModal_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : SocialFormModal_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function SocialFormModal_defineProperty(e, r, t) { return (r = SocialFormModal_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function SocialFormModal_toPropertyKey(t) { var i = SocialFormModal_toPrimitive(t, "string"); return "symbol" == SocialFormModal_typeof(i) ? i : i + ""; }
function SocialFormModal_toPrimitive(t, r) { if ("object" != SocialFormModal_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != SocialFormModal_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function SocialFormModal_slicedToArray(r, e) { return SocialFormModal_arrayWithHoles(r) || SocialFormModal_iterableToArrayLimit(r, e) || SocialFormModal_unsupportedIterableToArray(r, e) || SocialFormModal_nonIterableRest(); }
function SocialFormModal_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function SocialFormModal_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return SocialFormModal_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? SocialFormModal_arrayLikeToArray(r, a) : void 0; } }
function SocialFormModal_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function SocialFormModal_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function SocialFormModal_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var SocialFormModal_window$antd = window.antd,
  SocialFormModal_Button = SocialFormModal_window$antd.Button,
  SocialFormModal_Form = SocialFormModal_window$antd.Form,
  SocialFormModal_Input = SocialFormModal_window$antd.Input,
  SocialFormModal_Modal = SocialFormModal_window$antd.Modal,
  SocialFormModal_Row = SocialFormModal_window$antd.Row,
  SocialFormModal_Col = SocialFormModal_window$antd.Col;




var SocialFormModal_ = wp.i18n.__;
var SocialFormModal_React = window.React;
var SocialFormModal_useEffect = SocialFormModal_React.useEffect,
  SocialFormModal_useState = SocialFormModal_React.useState;

var SocialFormModal = function SocialFormModal(_ref) {
  var open = _ref.open,
    onCreate = _ref.onCreate,
    onCancel = _ref.onCancel,
    selected = _ref.selected,
    inputFields = _ref.inputFields;
  var _Form$useForm = SocialFormModal_Form.useForm(),
    _Form$useForm2 = SocialFormModal_slicedToArray(_Form$useForm, 1),
    form = _Form$useForm2[0];
  var _useState = SocialFormModal_useState(''),
    _useState2 = SocialFormModal_slicedToArray(_useState, 2),
    bgColor = _useState2[0],
    setbgColor = _useState2[1];
  var _useState3 = SocialFormModal_useState(''),
    _useState4 = SocialFormModal_slicedToArray(_useState3, 2),
    color = _useState4[0],
    setColor = _useState4[1];
  var _useState5 = SocialFormModal_useState(false),
    _useState6 = SocialFormModal_slicedToArray(_useState5, 2),
    isLoaded = _useState6[0],
    setIsLoaded = _useState6[1];
  SocialFormModal_useEffect(function () {
    setIsLoaded(false);
    if (selected) {
      var formValue = inputFields.filter(function (field) {
        var _field$id;
        return (field === null || field === void 0 || (_field$id = field.id) === null || _field$id === void 0 ? void 0 : _field$id.toString()) === selected;
      })[0];
      form.setFieldsValue(formValue);

      // If a selected value with a color is available, update the color
      if (formValue && formValue.bg_color) {
        setbgColor(formValue.bg_color);
        setColor(formValue.color);
      }
    } else {
      form.resetFields();
      setbgColor('');
      setColor('');
    }
    setTimeout(function () {
      setIsLoaded(true);
    }, 0);
  }, [selected, inputFields]);

  /**
  * Handles the change of color.
  *
  * @param {type} newColor - the new color value
  * @return {type} undefined
  */
  var handleBGColorChange = function handleBGColorChange(newColor) {
    setbgColor(newColor);
  };

  /**
  * Handles the change of color.
  *
  * @param {type} newColor - the new color value
  * @return {type} undefined
  */
  var handleColorChange = function handleColorChange(newColor) {
    setColor(newColor);
  };
  var filterOption = function filterOption(input, option) {
    var _option$label;
    return ((_option$label = option === null || option === void 0 ? void 0 : option.label) !== null && _option$label !== void 0 ? _option$label : '').toLowerCase().includes(input.toLowerCase());
  };
  return /*#__PURE__*/SocialFormModal_React.createElement(SocialFormModal_Modal, {
    className: "tt-custom-form-modal",
    open: open,
    centered: true
    // okText="Add question"
    ,
    okText: selected ? SocialFormModal_("Update social", "authorsy") : SocialFormModal_("Add social", "authorsy"),
    cancelText: SocialFormModal_("Cancel", "authorsy"),
    onCancel: onCancel,
    onOk: function onOk() {
      form.validateFields().then(function (values) {
        form.resetFields();
        onCreate(SocialFormModal_objectSpread(SocialFormModal_objectSpread({}, values), {}, {
          id: selected ? selected : new Date().valueOf().toString().toString(),
          bg_color: bgColor,
          color: color
        }));
      })["catch"](function (info) {
        console.log("Validate Failed:", info);
      });
    },
    closeIcon: /*#__PURE__*/SocialFormModal_React.createElement(CloseFillIcon, null),
    maskClosable: false
  }, /*#__PURE__*/SocialFormModal_React.createElement(SocialFormModal_Form, {
    className: "tt-custom-form-area",
    form: form,
    layout: "vertical",
    name: "social-form"
  }, /*#__PURE__*/SocialFormModal_React.createElement(components_TextInput, {
    label: SocialFormModal_("Title", "authorsy"),
    name: "title",
    type: "text",
    placeholder: SocialFormModal_("Social title", "authorsy")
  }), /*#__PURE__*/SocialFormModal_React.createElement(components_CustomSelectIcon, {
    className: "ea-input ea-input-icon",
    name: "icon",
    showSearch: true,
    placeholder: "Select icon",
    optionFilterProp: "children",
    filterOption: filterOption,
    options: icons,
    label: SocialFormModal_("Select Icon", "authorsy"),
    required: true
  }), /*#__PURE__*/SocialFormModal_React.createElement(components_TextInput, {
    label: SocialFormModal_("URL", "authorsy"),
    name: "url",
    required: true,
    type: "url",
    placeholder: SocialFormModal_("E.g. https://www.facebook.com", "authorsy")
  }), /*#__PURE__*/SocialFormModal_React.createElement("div", {
    className: "ant-col ant-form-item-label"
  }, /*#__PURE__*/SocialFormModal_React.createElement("label", null, SocialFormModal_("Color", "authorsy"))), /*#__PURE__*/SocialFormModal_React.createElement("div", {
    className: "ea-color-setting mb-20",
    style: {
      position: "relative"
    }
  }, isLoaded &&
  /*#__PURE__*/
  // Only render when data is loaded
  SocialFormModal_React.createElement(ColorPickerSetting, {
    name: 'color',
    defaultColor: color,
    onColorChange: handleColorChange
  })), /*#__PURE__*/SocialFormModal_React.createElement("div", {
    className: "ant-col ant-form-item-label"
  }, /*#__PURE__*/SocialFormModal_React.createElement("label", null, SocialFormModal_("Background Color", "authorsy"))), /*#__PURE__*/SocialFormModal_React.createElement("div", {
    className: "ea-color-setting mb-20",
    style: {
      position: "relative"
    }
  }, isLoaded &&
  /*#__PURE__*/
  // Only render when data is loaded
  SocialFormModal_React.createElement(ColorPickerSetting, {
    name: 'bg_color',
    defaultColor: bgColor,
    onColorChange: handleBGColorChange
  }))));
};
/* harmony default export */ const author_SocialFormModal = (SocialFormModal);
;// ./assets/src/admin/pages/author/SocialFormList.js
function SocialFormList_typeof(o) { "@babel/helpers - typeof"; return SocialFormList_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, SocialFormList_typeof(o); }
function SocialFormList_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function SocialFormList_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? SocialFormList_ownKeys(Object(t), !0).forEach(function (r) { SocialFormList_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : SocialFormList_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function SocialFormList_defineProperty(e, r, t) { return (r = SocialFormList_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function SocialFormList_toPropertyKey(t) { var i = SocialFormList_toPrimitive(t, "string"); return "symbol" == SocialFormList_typeof(i) ? i : i + ""; }
function SocialFormList_toPrimitive(t, r) { if ("object" != SocialFormList_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != SocialFormList_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function _toConsumableArray(r) { return _arrayWithoutHoles(r) || _iterableToArray(r) || SocialFormList_unsupportedIterableToArray(r) || _nonIterableSpread(); }
function _nonIterableSpread() { throw new TypeError("Invalid attempt to spread non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function _iterableToArray(r) { if ("undefined" != typeof Symbol && null != r[Symbol.iterator] || null != r["@@iterator"]) return Array.from(r); }
function _arrayWithoutHoles(r) { if (Array.isArray(r)) return SocialFormList_arrayLikeToArray(r); }
function SocialFormList_slicedToArray(r, e) { return SocialFormList_arrayWithHoles(r) || SocialFormList_iterableToArrayLimit(r, e) || SocialFormList_unsupportedIterableToArray(r, e) || SocialFormList_nonIterableRest(); }
function SocialFormList_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function SocialFormList_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return SocialFormList_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? SocialFormList_arrayLikeToArray(r, a) : void 0; } }
function SocialFormList_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function SocialFormList_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function SocialFormList_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var SocialFormList_React = window.React;
var SocialFormList_useState = SocialFormList_React.useState,
  SocialFormList_useEffect = SocialFormList_React.useEffect;
var SocialFormList_window$antd = window.antd,
  SocialFormList_Form = SocialFormList_window$antd.Form,
  SocialFormList_Button = SocialFormList_window$antd.Button,
  SocialFormList_Col = SocialFormList_window$antd.Col,
  SocialFormList_Row = SocialFormList_window$antd.Row,
  SocialFormList_Typography = SocialFormList_window$antd.Typography,
  SocialFormList_Tooltip = SocialFormList_window$antd.Tooltip;
var SocialFormList_Title = SocialFormList_Typography.Title,
  SocialFormList_Text = SocialFormList_Typography.Text;



var SocialFormList_ = wp.i18n.__;

/**
 * Renders a list of social form input fields.
 *
 * @param {object} inputFields - The array of input fields.
 * @param {function} setInputFields - The function to update the input fields state.
 * @return {JSX.Element} The rendered list of social form input fields.
 */
function SocialFormList(_ref) {
  var inputFields = _ref.inputFields,
    setInputFields = _ref.setInputFields;
  var _useState = SocialFormList_useState(false),
    _useState2 = SocialFormList_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var _useState3 = SocialFormList_useState(false),
    _useState4 = SocialFormList_slicedToArray(_useState3, 2),
    open = _useState4[0],
    setOpen = _useState4[1];
  var _useState5 = SocialFormList_useState(null),
    _useState6 = SocialFormList_slicedToArray(_useState5, 2),
    selected = _useState6[0],
    setSelected = _useState6[1];
  var limit = wp.hooks.applyFilters("socialLimit", 5);

  // Input field create
  var onCreate = function onCreate(values) {
    var foundedIndex = inputFields.findIndex(function (field) {
      return field.id === values.id;
    });
    if (foundedIndex >= 0) {
      var newFields = _toConsumableArray(inputFields);
      newFields[foundedIndex] = values;
      setInputFields(newFields);
    } else {
      setInputFields([].concat(_toConsumableArray(inputFields), [SocialFormList_objectSpread({}, values)]));
    }
    setOpen(false);
    setSelected(null);
  };

  // Input field clone
  var handleClone = function handleClone(id) {
    var found = inputFields.findIndex(function (field) {
      return field.id === id;
    });
    if ((inputFields === null || inputFields === void 0 ? void 0 : inputFields.length) >= limit) {
      return;
    }
    if (found >= 0) {
      var objToCopy = SocialFormList_objectSpread({}, inputFields[found]);
      objToCopy.id = new Date().valueOf().toString();
      setInputFields(inputFields.splice(found, 0, objToCopy));
    }
    var clonedObjects = _toConsumableArray(inputFields);
    setInputFields(clonedObjects);
  };
  return /*#__PURE__*/SocialFormList_React.createElement(SocialFormList_React.Fragment, null, inputFields && Array.isArray(inputFields) && inputFields.length ? inputFields.map(function (item, id) {
    return /*#__PURE__*/SocialFormList_React.createElement(SocialFormList_Row, {
      align: "middle",
      justify: "space-between",
      className: "ea-soocial-row",
      key: id
    }, /*#__PURE__*/SocialFormList_React.createElement("div", {
      className: "ea-field-name-info"
    }, /*#__PURE__*/SocialFormList_React.createElement(SocialFormList_Title, {
      className: "mb-0",
      level: 5
    }, item === null || item === void 0 ? void 0 : item.title)), /*#__PURE__*/SocialFormList_React.createElement("div", {
      className: "ea-field-action-info"
    }, /*#__PURE__*/SocialFormList_React.createElement(SocialFormList_Tooltip, {
      title: "Edit"
    }, /*#__PURE__*/SocialFormList_React.createElement(SocialFormList_Button, {
      style: {
        border: 0,
        backgroundColor: "#eee"
      },
      onClick: function onClick() {
        var _item$id;
        setSelected(item === null || item === void 0 || (_item$id = item.id) === null || _item$id === void 0 ? void 0 : _item$id.toString());
        setOpen(true);
      }
    }, /*#__PURE__*/SocialFormList_React.createElement(EditIcon, null))), /*#__PURE__*/SocialFormList_React.createElement(SocialFormList_Tooltip, {
      title: "Clone"
    }, /*#__PURE__*/SocialFormList_React.createElement(SocialFormList_Button, {
      style: {
        border: 0,
        backgroundColor: "#eee"
      },
      onClick: function onClick() {
        return handleClone(item === null || item === void 0 ? void 0 : item.id);
      }
    }, /*#__PURE__*/SocialFormList_React.createElement(CloneIcon, null))), /*#__PURE__*/SocialFormList_React.createElement(SocialFormList_Tooltip, {
      title: "Delete"
    }, /*#__PURE__*/SocialFormList_React.createElement(SocialFormList_Button, {
      style: {
        border: 0,
        backgroundColor: "#FFEDEE"
      },
      onClick: function onClick() {
        setInputFields(function (data) {
          return data === null || data === void 0 ? void 0 : data.filter(function (list) {
            return list.id !== (item === null || item === void 0 ? void 0 : item.id);
          });
        });
      }
    }, /*#__PURE__*/SocialFormList_React.createElement(DeleteIcon, null)))));
  }) : null, /*#__PURE__*/SocialFormList_React.createElement("br", null), inputFields && Array.isArray(inputFields) && (inputFields === null || inputFields === void 0 ? void 0 : inputFields.length) >= limit ? /*#__PURE__*/SocialFormList_React.createElement(components_GoProButton, null) : /*#__PURE__*/SocialFormList_React.createElement(SocialFormList_React.Fragment, null, /*#__PURE__*/SocialFormList_React.createElement(SocialFormList_Button, {
    className: "ea-add-social-field",
    type: "link",
    onClick: function onClick() {
      setOpen(true);
    }
  }, /*#__PURE__*/SocialFormList_React.createElement(PlusIcon, {
    color: "#1890ff"
  }), SocialFormList_(" Add Social", "authorsy"))), /*#__PURE__*/SocialFormList_React.createElement(author_SocialFormModal, {
    selected: selected,
    inputFields: inputFields,
    open: open,
    onCreate: onCreate,
    onCancel: function onCancel() {
      setSelected(null);
      setOpen(false);
    }
  }));
}
/* harmony default export */ const author_SocialFormList = (SocialFormList);
;// ./assets/src/admin/pages/author/Social.js
function Social_typeof(o) { "@babel/helpers - typeof"; return Social_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, Social_typeof(o); }
function Social_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function Social_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? Social_ownKeys(Object(t), !0).forEach(function (r) { Social_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : Social_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function Social_defineProperty(e, r, t) { return (r = Social_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function Social_toPropertyKey(t) { var i = Social_toPrimitive(t, "string"); return "symbol" == Social_typeof(i) ? i : i + ""; }
function Social_toPrimitive(t, r) { if ("object" != Social_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != Social_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function Social_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return Social_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (Social_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, Social_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, Social_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), Social_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", Social_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), Social_regeneratorDefine2(u), Social_regeneratorDefine2(u, o, "Generator"), Social_regeneratorDefine2(u, n, function () { return this; }), Social_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (Social_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function Social_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } Social_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { Social_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, Social_regeneratorDefine2(e, r, n, t); }
function Social_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function Social_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { Social_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { Social_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function Social_slicedToArray(r, e) { return Social_arrayWithHoles(r) || Social_iterableToArrayLimit(r, e) || Social_unsupportedIterableToArray(r, e) || Social_nonIterableRest(); }
function Social_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function Social_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return Social_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? Social_arrayLikeToArray(r, a) : void 0; } }
function Social_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function Social_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function Social_arrayWithHoles(r) { if (Array.isArray(r)) return r; }

var Social_React = window.React;



var Social_ = wp.i18n.__;
var Social_useState = Social_React.useState,
  Social_useEffect = Social_React.useEffect;


var Social_window$antd = window.antd,
  Social_Form = Social_window$antd.Form,
  Social_Button = Social_window$antd.Button,
  Social_Col = Social_window$antd.Col,
  Social_Row = Social_window$antd.Row,
  Social_Typography = Social_window$antd.Typography,
  Social_Tooltip = Social_window$antd.Tooltip;
var Social_Title = Social_Typography.Title,
  Social_Text = Social_Typography.Text;
var Social_authorsy = window.authorsy;
function Social() {
  var _useStateValue = useStateValue(),
    _useStateValue2 = Social_slicedToArray(_useStateValue, 2),
    _useStateValue2$ = _useStateValue2[0],
    authorReducer = _useStateValue2$.author,
    settingsReducer = _useStateValue2$.settings,
    dispatch = _useStateValue2[1];
  var author = authorReducer.author;
  var social = author.social;
  var _useState = Social_useState(null),
    _useState2 = Social_slicedToArray(_useState, 2),
    inputFields = _useState2[0],
    setInputFields = _useState2[1];
  var _useState3 = Social_useState(false),
    _useState4 = Social_slicedToArray(_useState3, 2),
    loading = _useState4[0],
    setLoading = _useState4[1];
  var _Form$useForm = Social_Form.useForm(),
    _Form$useForm2 = Social_slicedToArray(_Form$useForm, 1),
    form = _Form$useForm2[0];
  var _useSearchParams = useSearchParams(),
    _useSearchParams2 = Social_slicedToArray(_useSearchParams, 1),
    searchParams = _useSearchParams2[0];
  var id = getValidId(searchParams.get("id")) || getValidId(Social_authorsy === null || Social_authorsy === void 0 ? void 0 : Social_authorsy.current_user_id);

  /**
   * get author data
   */
  Social_useEffect(function () {
    var loadData = /*#__PURE__*/function () {
      var _ref = Social_asyncToGenerator(/*#__PURE__*/Social_regenerator().m(function _callee() {
        return Social_regenerator().w(function (_context) {
          while (1) switch (_context.n) {
            case 0:
              //TODO no need to call single author api here... already called in update page.
              if (id) {
                setLoading(true);
                form.setFieldsValue(author);
                setLoading(false);
              }
            case 1:
              return _context.a(2);
          }
        }, _callee);
      }));
      return function loadData() {
        return _ref.apply(this, arguments);
      };
    }();
    loadData();
    return function () {};
  }, []);

  /**
   * On finish method that can handle author create
   * @param {Object} values
   */
  var onFinish = /*#__PURE__*/function () {
    var _ref2 = Social_asyncToGenerator(/*#__PURE__*/Social_regenerator().m(function _callee2(values) {
      var _res$data;
      var res;
      return Social_regenerator().w(function (_context2) {
        while (1) switch (_context2.n) {
          case 0:
            setLoading(true);
            _context2.n = 1;
            return updateAuthorApi({
              id: id,
              values: Social_objectSpread(Social_objectSpread(Social_objectSpread({}, author), values), {}, {
                social: inputFields
              })
            });
          case 1:
            res = _context2.v;
            dispatch({
              type: actions.SET_AUTHOR,
              payload: res === null || res === void 0 || (_res$data = res.data) === null || _res$data === void 0 ? void 0 : _res$data.data
            });
            setLoading(false);
          case 2:
            return _context2.a(2);
        }
      }, _callee2);
    }));
    return function onFinish(_x) {
      return _ref2.apply(this, arguments);
    };
  }();

  /**
   * On finish faild method that can handle author create faild
   * @param {Object} values
   */
  var onFinishFailed = function onFinishFailed(errorInfo) {
    message.error(errorInfo);
  };
  Social_useEffect(function () {
    setInputFields(social || []);
  }, [social]);
  return /*#__PURE__*/Social_React.createElement(Social_Form, {
    form: form,
    name: "social_form",
    layout: "vertical",
    autoComplete: "on",
    onFinish: onFinish,
    className: "ea-social-form",
    onFinishFailed: onFinishFailed,
    initialValues: {
      social: inputFields
    }
  }, /*#__PURE__*/Social_React.createElement("div", {
    className: "ea-social-form-container ea-mb-30",
    id: "extra_field_in_booking"
  }, /*#__PURE__*/Social_React.createElement("div", null, /*#__PURE__*/Social_React.createElement("div", {
    className: "ea-social-form-header mb-30"
  }, /*#__PURE__*/Social_React.createElement(Social_Title, {
    level: 5,
    className: "mb-0"
  }, Social_("Author Social bio", "timetics")), /*#__PURE__*/Social_React.createElement(Social_Text, {
    className: "ea-social-form-desc"
  }, Social_("Add social bio for your author.", "authorsy"))), /*#__PURE__*/Social_React.createElement("div", {
    className: "ea-social-form-list"
  }, /*#__PURE__*/Social_React.createElement(author_SocialFormList, {
    inputFields: inputFields,
    setInputFields: setInputFields
  }))), /*#__PURE__*/Social_React.createElement(Social_Row, {
    justify: "end"
  }, /*#__PURE__*/Social_React.createElement(Social_Col, null, /*#__PURE__*/Social_React.createElement(Social_Button, {
    loading: loading,
    size: "large",
    type: "primary",
    htmlType: "submit"
  }, Social_("Save Updates", "authorsy"))))));
}
/* harmony default export */ const author_Social = (Social);
;// ./assets/src/admin/pages/author/ExtraBioFormModal.js
function ExtraBioFormModal_typeof(o) { "@babel/helpers - typeof"; return ExtraBioFormModal_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, ExtraBioFormModal_typeof(o); }
function ExtraBioFormModal_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function ExtraBioFormModal_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? ExtraBioFormModal_ownKeys(Object(t), !0).forEach(function (r) { ExtraBioFormModal_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : ExtraBioFormModal_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function ExtraBioFormModal_defineProperty(e, r, t) { return (r = ExtraBioFormModal_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function ExtraBioFormModal_toPropertyKey(t) { var i = ExtraBioFormModal_toPrimitive(t, "string"); return "symbol" == ExtraBioFormModal_typeof(i) ? i : i + ""; }
function ExtraBioFormModal_toPrimitive(t, r) { if ("object" != ExtraBioFormModal_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != ExtraBioFormModal_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function ExtraBioFormModal_slicedToArray(r, e) { return ExtraBioFormModal_arrayWithHoles(r) || ExtraBioFormModal_iterableToArrayLimit(r, e) || ExtraBioFormModal_unsupportedIterableToArray(r, e) || ExtraBioFormModal_nonIterableRest(); }
function ExtraBioFormModal_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function ExtraBioFormModal_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return ExtraBioFormModal_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? ExtraBioFormModal_arrayLikeToArray(r, a) : void 0; } }
function ExtraBioFormModal_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function ExtraBioFormModal_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function ExtraBioFormModal_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var ExtraBioFormModal_window$antd = window.antd,
  ExtraBioFormModal_Button = ExtraBioFormModal_window$antd.Button,
  ExtraBioFormModal_Form = ExtraBioFormModal_window$antd.Form,
  ExtraBioFormModal_Input = ExtraBioFormModal_window$antd.Input,
  ExtraBioFormModal_Modal = ExtraBioFormModal_window$antd.Modal,
  ExtraBioFormModal_Row = ExtraBioFormModal_window$antd.Row,
  ExtraBioFormModal_Col = ExtraBioFormModal_window$antd.Col;




var ExtraBioFormModal_ = wp.i18n.__;
var ExtraBioFormModal_React = window.React;
var ExtraBioFormModal_useEffect = ExtraBioFormModal_React.useEffect,
  ExtraBioFormModal_useState = ExtraBioFormModal_React.useState;

var ExtraBioFormModal_SocialFormModal = function SocialFormModal(_ref) {
  var open = _ref.open,
    onCreate = _ref.onCreate,
    onCancel = _ref.onCancel,
    selected = _ref.selected,
    inputFields = _ref.inputFields;
  var _Form$useForm = ExtraBioFormModal_Form.useForm(),
    _Form$useForm2 = ExtraBioFormModal_slicedToArray(_Form$useForm, 1),
    form = _Form$useForm2[0];
  var _useState = ExtraBioFormModal_useState(''),
    _useState2 = ExtraBioFormModal_slicedToArray(_useState, 2),
    bgColor = _useState2[0],
    setbgColor = _useState2[1];
  var _useState3 = ExtraBioFormModal_useState(''),
    _useState4 = ExtraBioFormModal_slicedToArray(_useState3, 2),
    color = _useState4[0],
    setColor = _useState4[1];
  var _useState5 = ExtraBioFormModal_useState(false),
    _useState6 = ExtraBioFormModal_slicedToArray(_useState5, 2),
    isLoaded = _useState6[0],
    setIsLoaded = _useState6[1];
  ExtraBioFormModal_useEffect(function () {
    setIsLoaded(false);
    if (selected) {
      var formValue = inputFields.filter(function (field) {
        var _field$id;
        return (field === null || field === void 0 || (_field$id = field.id) === null || _field$id === void 0 ? void 0 : _field$id.toString()) === selected;
      })[0];
      form.setFieldsValue(formValue);

      // If a selected value with a color is available, update the color
      if (formValue && formValue.bg_color) {
        setbgColor(formValue.bg_color);
        setColor(formValue.color);
      }
    } else {
      form.resetFields();
      setbgColor('');
      setColor('');
    }
    setTimeout(function () {
      setIsLoaded(true);
    }, 0);
  }, [selected, inputFields]);

  /**
  * Handles the change of color.
  *
  * @param {type} newColor - the new color value
  * @return {type} undefined
  */
  var handleBGColorChange = function handleBGColorChange(newColor) {
    setbgColor(newColor);
  };

  /**
  * Handles the change of color.
  *
  * @param {type} newColor - the new color value
  * @return {type} undefined
  */
  var handleColorChange = function handleColorChange(newColor) {
    setColor(newColor);
  };
  var filterOption = function filterOption(input, option) {
    var _option$label;
    return ((_option$label = option === null || option === void 0 ? void 0 : option.label) !== null && _option$label !== void 0 ? _option$label : '').toLowerCase().includes(input.toLowerCase());
  };
  return /*#__PURE__*/ExtraBioFormModal_React.createElement(ExtraBioFormModal_Modal, {
    className: "tt-custom-form-modal",
    open: open,
    centered: true
    // okText="Add question"
    ,
    okText: selected ? ExtraBioFormModal_("Update Extra Bio", "authorsy") : ExtraBioFormModal_("Add Extra Bio", "authorsy"),
    cancelText: ExtraBioFormModal_("Cancel", "authorsy"),
    onCancel: onCancel,
    onOk: function onOk() {
      form.validateFields().then(function (values) {
        form.resetFields();
        onCreate(ExtraBioFormModal_objectSpread(ExtraBioFormModal_objectSpread({}, values), {}, {
          id: selected ? selected : new Date().valueOf().toString().toString(),
          bg_color: bgColor,
          color: color
        }));
      })["catch"](function (info) {
        console.log("Validate Failed:", info);
      });
    },
    closeIcon: /*#__PURE__*/ExtraBioFormModal_React.createElement(CloseFillIcon, null),
    maskClosable: false
  }, /*#__PURE__*/ExtraBioFormModal_React.createElement(ExtraBioFormModal_Form, {
    className: "tt-custom-form-area",
    form: form,
    layout: "vertical",
    name: "social-form"
  }, /*#__PURE__*/ExtraBioFormModal_React.createElement(components_TextInput, {
    label: ExtraBioFormModal_("Title", "authorsy"),
    name: "title",
    type: "text",
    placeholder: ExtraBioFormModal_("Social title", "authorsy")
  }), /*#__PURE__*/ExtraBioFormModal_React.createElement(components_CustomSelectIcon, {
    className: "ea-input ea-input-icon",
    name: "icon",
    showSearch: true,
    placeholder: "Select icon",
    optionFilterProp: "children",
    filterOption: filterOption,
    options: icons,
    label: ExtraBioFormModal_("Select Icon", "authorsy"),
    required: true
  }), /*#__PURE__*/ExtraBioFormModal_React.createElement(components_TextInput, {
    label: ExtraBioFormModal_("URL", "authorsy"),
    name: "url",
    required: true,
    type: "url",
    placeholder: ExtraBioFormModal_("E.g. https://www.paypal.com", "authorsy")
  }), /*#__PURE__*/ExtraBioFormModal_React.createElement("div", {
    className: "ant-col ant-form-item-label"
  }, /*#__PURE__*/ExtraBioFormModal_React.createElement("label", null, ExtraBioFormModal_("Color", "authorsy"))), /*#__PURE__*/ExtraBioFormModal_React.createElement("div", {
    className: "ea-color-setting mb-20",
    style: {
      position: "relative"
    }
  }, isLoaded &&
  /*#__PURE__*/
  // Only render when data is loaded
  ExtraBioFormModal_React.createElement(ColorPickerSetting, {
    name: 'color',
    defaultColor: color,
    onColorChange: handleColorChange
  })), /*#__PURE__*/ExtraBioFormModal_React.createElement("div", {
    className: "ant-col ant-form-item-label"
  }, /*#__PURE__*/ExtraBioFormModal_React.createElement("label", null, ExtraBioFormModal_("Background Color", "authorsy"))), /*#__PURE__*/ExtraBioFormModal_React.createElement("div", {
    className: "ea-color-setting mb-20",
    style: {
      position: "relative"
    }
  }, isLoaded &&
  /*#__PURE__*/
  // Only render when data is loaded
  ExtraBioFormModal_React.createElement(ColorPickerSetting, {
    name: 'bg_color',
    defaultColor: bgColor,
    onColorChange: handleBGColorChange
  }))));
};
/* harmony default export */ const ExtraBioFormModal = (ExtraBioFormModal_SocialFormModal);
;// ./assets/src/admin/pages/author/ExtraBioFormList.js
function ExtraBioFormList_typeof(o) { "@babel/helpers - typeof"; return ExtraBioFormList_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, ExtraBioFormList_typeof(o); }
function ExtraBioFormList_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function ExtraBioFormList_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? ExtraBioFormList_ownKeys(Object(t), !0).forEach(function (r) { ExtraBioFormList_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : ExtraBioFormList_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function ExtraBioFormList_defineProperty(e, r, t) { return (r = ExtraBioFormList_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function ExtraBioFormList_toPropertyKey(t) { var i = ExtraBioFormList_toPrimitive(t, "string"); return "symbol" == ExtraBioFormList_typeof(i) ? i : i + ""; }
function ExtraBioFormList_toPrimitive(t, r) { if ("object" != ExtraBioFormList_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != ExtraBioFormList_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function ExtraBioFormList_toConsumableArray(r) { return ExtraBioFormList_arrayWithoutHoles(r) || ExtraBioFormList_iterableToArray(r) || ExtraBioFormList_unsupportedIterableToArray(r) || ExtraBioFormList_nonIterableSpread(); }
function ExtraBioFormList_nonIterableSpread() { throw new TypeError("Invalid attempt to spread non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function ExtraBioFormList_iterableToArray(r) { if ("undefined" != typeof Symbol && null != r[Symbol.iterator] || null != r["@@iterator"]) return Array.from(r); }
function ExtraBioFormList_arrayWithoutHoles(r) { if (Array.isArray(r)) return ExtraBioFormList_arrayLikeToArray(r); }
function ExtraBioFormList_slicedToArray(r, e) { return ExtraBioFormList_arrayWithHoles(r) || ExtraBioFormList_iterableToArrayLimit(r, e) || ExtraBioFormList_unsupportedIterableToArray(r, e) || ExtraBioFormList_nonIterableRest(); }
function ExtraBioFormList_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function ExtraBioFormList_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return ExtraBioFormList_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? ExtraBioFormList_arrayLikeToArray(r, a) : void 0; } }
function ExtraBioFormList_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function ExtraBioFormList_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function ExtraBioFormList_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var ExtraBioFormList_React = window.React;
var ExtraBioFormList_useState = ExtraBioFormList_React.useState,
  ExtraBioFormList_useEffect = ExtraBioFormList_React.useEffect;
var ExtraBioFormList_window$antd = window.antd,
  ExtraBioFormList_Form = ExtraBioFormList_window$antd.Form,
  ExtraBioFormList_Button = ExtraBioFormList_window$antd.Button,
  ExtraBioFormList_Col = ExtraBioFormList_window$antd.Col,
  ExtraBioFormList_Row = ExtraBioFormList_window$antd.Row,
  ExtraBioFormList_Typography = ExtraBioFormList_window$antd.Typography,
  ExtraBioFormList_Tooltip = ExtraBioFormList_window$antd.Tooltip;
var ExtraBioFormList_Title = ExtraBioFormList_Typography.Title,
  ExtraBioFormList_Text = ExtraBioFormList_Typography.Text;


var ExtraBioFormList_ = wp.i18n.__;

/**
 * Renders a list of social form input fields.
 *
 * @param {object} inputFields - The array of input fields.
 * @param {function} setInputFields - The function to update the input fields state.
 * @return {JSX.Element} The rendered list of social form input fields.
 */
function ExtraBioFormList(_ref) {
  var inputFields = _ref.inputFields,
    setInputFields = _ref.setInputFields;
  var _useState = ExtraBioFormList_useState(false),
    _useState2 = ExtraBioFormList_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var _useState3 = ExtraBioFormList_useState(false),
    _useState4 = ExtraBioFormList_slicedToArray(_useState3, 2),
    open = _useState4[0],
    setOpen = _useState4[1];
  var _useState5 = ExtraBioFormList_useState(null),
    _useState6 = ExtraBioFormList_slicedToArray(_useState5, 2),
    selected = _useState6[0],
    setSelected = _useState6[1];
  var limit = wp.hooks.applyFilters("socialLimit", 5);

  // Input field create
  var onCreate = function onCreate(values) {
    var foundedIndex = inputFields.findIndex(function (field) {
      return field.id === values.id;
    });
    if (foundedIndex >= 0) {
      var newFields = ExtraBioFormList_toConsumableArray(inputFields);
      newFields[foundedIndex] = values;
      setInputFields(newFields);
    } else {
      setInputFields([].concat(ExtraBioFormList_toConsumableArray(inputFields), [ExtraBioFormList_objectSpread({}, values)]));
    }
    setOpen(false);
    setSelected(null);
  };

  // Input field clone
  var handleClone = function handleClone(id) {
    var found = inputFields.findIndex(function (field) {
      return field.id === id;
    });
    if ((inputFields === null || inputFields === void 0 ? void 0 : inputFields.length) >= limit) {
      return;
    }
    if (found >= 0) {
      var objToCopy = ExtraBioFormList_objectSpread({}, inputFields[found]);
      objToCopy.id = new Date().valueOf().toString();
      setInputFields(inputFields.splice(found, 0, objToCopy));
    }
    var clonedObjects = ExtraBioFormList_toConsumableArray(inputFields);
    setInputFields(clonedObjects);
  };
  return /*#__PURE__*/ExtraBioFormList_React.createElement(ExtraBioFormList_React.Fragment, null, inputFields && Array.isArray(inputFields) && inputFields.length ? inputFields.map(function (item, id) {
    return /*#__PURE__*/ExtraBioFormList_React.createElement(ExtraBioFormList_Row, {
      align: "middle",
      justify: "space-between",
      className: "ea-soocial-row",
      key: id
    }, /*#__PURE__*/ExtraBioFormList_React.createElement("div", {
      className: "ea-field-name-info"
    }, /*#__PURE__*/ExtraBioFormList_React.createElement(ExtraBioFormList_Title, {
      className: "mb-0",
      level: 5
    }, item === null || item === void 0 ? void 0 : item.title)), /*#__PURE__*/ExtraBioFormList_React.createElement("div", {
      className: "ea-field-action-info"
    }, /*#__PURE__*/ExtraBioFormList_React.createElement(ExtraBioFormList_Tooltip, {
      title: "Edit"
    }, /*#__PURE__*/ExtraBioFormList_React.createElement(ExtraBioFormList_Button, {
      style: {
        border: 0,
        backgroundColor: "#eee"
      },
      onClick: function onClick() {
        var _item$id;
        setSelected(item === null || item === void 0 || (_item$id = item.id) === null || _item$id === void 0 ? void 0 : _item$id.toString());
        setOpen(true);
      }
    }, /*#__PURE__*/ExtraBioFormList_React.createElement(EditIcon, null))), /*#__PURE__*/ExtraBioFormList_React.createElement(ExtraBioFormList_Tooltip, {
      title: "Clone"
    }, /*#__PURE__*/ExtraBioFormList_React.createElement(ExtraBioFormList_Button, {
      style: {
        border: 0,
        backgroundColor: "#eee"
      },
      onClick: function onClick() {
        return handleClone(item === null || item === void 0 ? void 0 : item.id);
      }
    }, /*#__PURE__*/ExtraBioFormList_React.createElement(CloneIcon, null))), /*#__PURE__*/ExtraBioFormList_React.createElement(ExtraBioFormList_Tooltip, {
      title: "Delete"
    }, /*#__PURE__*/ExtraBioFormList_React.createElement(ExtraBioFormList_Button, {
      style: {
        border: 0,
        backgroundColor: "#FFEDEE"
      },
      onClick: function onClick() {
        setInputFields(function (data) {
          return data === null || data === void 0 ? void 0 : data.filter(function (list) {
            return list.id !== (item === null || item === void 0 ? void 0 : item.id);
          });
        });
      }
    }, /*#__PURE__*/ExtraBioFormList_React.createElement(DeleteIcon, null)))));
  }) : null, /*#__PURE__*/ExtraBioFormList_React.createElement("br", null), /*#__PURE__*/ExtraBioFormList_React.createElement(ExtraBioFormList_Button, {
    className: "ea-add-social-field",
    type: "link",
    onClick: function onClick() {
      setOpen(true);
    }
  }, /*#__PURE__*/ExtraBioFormList_React.createElement(PlusIcon, {
    color: "#1890ff"
  }), ExtraBioFormList_(" Add Extra Bio", "authorsy")), /*#__PURE__*/ExtraBioFormList_React.createElement(ExtraBioFormModal, {
    selected: selected,
    inputFields: inputFields,
    open: open,
    onCreate: onCreate,
    onCancel: function onCancel() {
      setSelected(null);
      setOpen(false);
    }
  }));
}
/* harmony default export */ const author_ExtraBioFormList = (ExtraBioFormList);
;// ./assets/src/admin/pages/author/ExtraBio.js
function ExtraBio_typeof(o) { "@babel/helpers - typeof"; return ExtraBio_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, ExtraBio_typeof(o); }
function ExtraBio_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function ExtraBio_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? ExtraBio_ownKeys(Object(t), !0).forEach(function (r) { ExtraBio_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : ExtraBio_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function ExtraBio_defineProperty(e, r, t) { return (r = ExtraBio_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function ExtraBio_toPropertyKey(t) { var i = ExtraBio_toPrimitive(t, "string"); return "symbol" == ExtraBio_typeof(i) ? i : i + ""; }
function ExtraBio_toPrimitive(t, r) { if ("object" != ExtraBio_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != ExtraBio_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function ExtraBio_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return ExtraBio_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (ExtraBio_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, ExtraBio_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, ExtraBio_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), ExtraBio_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", ExtraBio_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), ExtraBio_regeneratorDefine2(u), ExtraBio_regeneratorDefine2(u, o, "Generator"), ExtraBio_regeneratorDefine2(u, n, function () { return this; }), ExtraBio_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (ExtraBio_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function ExtraBio_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } ExtraBio_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { ExtraBio_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, ExtraBio_regeneratorDefine2(e, r, n, t); }
function ExtraBio_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function ExtraBio_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { ExtraBio_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { ExtraBio_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function ExtraBio_slicedToArray(r, e) { return ExtraBio_arrayWithHoles(r) || ExtraBio_iterableToArrayLimit(r, e) || ExtraBio_unsupportedIterableToArray(r, e) || ExtraBio_nonIterableRest(); }
function ExtraBio_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function ExtraBio_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return ExtraBio_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? ExtraBio_arrayLikeToArray(r, a) : void 0; } }
function ExtraBio_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function ExtraBio_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function ExtraBio_arrayWithHoles(r) { if (Array.isArray(r)) return r; }

var ExtraBio_React = window.React;



var ExtraBio_ = wp.i18n.__;
var ExtraBio_useState = ExtraBio_React.useState,
  ExtraBio_useEffect = ExtraBio_React.useEffect;


var ExtraBio_window$antd = window.antd,
  ExtraBio_Form = ExtraBio_window$antd.Form,
  ExtraBio_Button = ExtraBio_window$antd.Button,
  ExtraBio_Col = ExtraBio_window$antd.Col,
  ExtraBio_Row = ExtraBio_window$antd.Row,
  ExtraBio_Typography = ExtraBio_window$antd.Typography,
  ExtraBio_Tooltip = ExtraBio_window$antd.Tooltip;
var ExtraBio_Title = ExtraBio_Typography.Title,
  ExtraBio_Text = ExtraBio_Typography.Text;
var ExtraBio_authorsy = window.authorsy;

function ExtraBio() {
  var _window;
  var _useStateValue = useStateValue(),
    _useStateValue2 = ExtraBio_slicedToArray(_useStateValue, 2),
    _useStateValue2$ = _useStateValue2[0],
    authorReducer = _useStateValue2$.author,
    settingsReducer = _useStateValue2$.settings,
    dispatch = _useStateValue2[1];
  var author = authorReducer.author;
  var extra_bio = author.extra_bio;
  var _useState = ExtraBio_useState(null),
    _useState2 = ExtraBio_slicedToArray(_useState, 2),
    inputFields = _useState2[0],
    setInputFields = _useState2[1];
  var _useState3 = ExtraBio_useState(false),
    _useState4 = ExtraBio_slicedToArray(_useState3, 2),
    loading = _useState4[0],
    setLoading = _useState4[1];
  var _Form$useForm = ExtraBio_Form.useForm(),
    _Form$useForm2 = ExtraBio_slicedToArray(_Form$useForm, 1),
    form = _Form$useForm2[0];
  var _useSearchParams = useSearchParams(),
    _useSearchParams2 = ExtraBio_slicedToArray(_useSearchParams, 1),
    searchParams = _useSearchParams2[0];
  var id = getValidId(searchParams.get("id")) || getValidId(ExtraBio_authorsy === null || ExtraBio_authorsy === void 0 ? void 0 : ExtraBio_authorsy.current_user_id);

  /**
   * get author data
   */
  ExtraBio_useEffect(function () {
    var loadData = /*#__PURE__*/function () {
      var _ref = ExtraBio_asyncToGenerator(/*#__PURE__*/ExtraBio_regenerator().m(function _callee() {
        return ExtraBio_regenerator().w(function (_context) {
          while (1) switch (_context.n) {
            case 0:
              //TODO no need to call single author api here... already called in update page.
              if (id) {
                setLoading(true);
                form.setFieldsValue(author);
                setLoading(false);
              }
            case 1:
              return _context.a(2);
          }
        }, _callee);
      }));
      return function loadData() {
        return _ref.apply(this, arguments);
      };
    }();
    loadData();
    return function () {};
  }, []);

  /**
   * On finish method that can handle author create
   * @param {Object} values
   */
  var onFinish = /*#__PURE__*/function () {
    var _ref2 = ExtraBio_asyncToGenerator(/*#__PURE__*/ExtraBio_regenerator().m(function _callee2(values) {
      var _res$data;
      var res;
      return ExtraBio_regenerator().w(function (_context2) {
        while (1) switch (_context2.n) {
          case 0:
            setLoading(true);
            _context2.n = 1;
            return updateAuthorApi({
              id: id,
              values: ExtraBio_objectSpread(ExtraBio_objectSpread(ExtraBio_objectSpread({}, author), values), {}, {
                extra_bio: inputFields
              })
            });
          case 1:
            res = _context2.v;
            dispatch({
              type: actions.SET_AUTHOR,
              payload: res === null || res === void 0 || (_res$data = res.data) === null || _res$data === void 0 ? void 0 : _res$data.data
            });
            setLoading(false);
          case 2:
            return _context2.a(2);
        }
      }, _callee2);
    }));
    return function onFinish(_x) {
      return _ref2.apply(this, arguments);
    };
  }();

  /**
   * On finish faild method that can handle author create faild
   * @param {Object} values
   */
  var onFinishFailed = function onFinishFailed(errorInfo) {
    message.error(errorInfo);
  };
  ExtraBio_useEffect(function () {
    setInputFields(extra_bio || []);
  }, [extra_bio]);
  return /*#__PURE__*/ExtraBio_React.createElement(ExtraBio_Form, {
    form: form,
    name: "extra_bio_form",
    layout: "vertical",
    autoComplete: "on",
    onFinish: onFinish,
    className: "ea-social-form",
    onFinishFailed: onFinishFailed,
    initialValues: {
      extra_bio: inputFields
    }
  }, /*#__PURE__*/ExtraBio_React.createElement("div", {
    className: "ea-social-form-container ea-mb-30",
    id: "extra_field_in_booking"
  }, /*#__PURE__*/ExtraBio_React.createElement("div", null, /*#__PURE__*/ExtraBio_React.createElement("div", {
    className: "ea-social-form-header mb-30"
  }, /*#__PURE__*/ExtraBio_React.createElement(ExtraBio_Title, {
    level: 5,
    className: "mb-0"
  }, ExtraBio_("Author extra bio", "authorsy")), /*#__PURE__*/ExtraBio_React.createElement(ExtraBio_Text, {
    className: "ea-social-form-desc"
  }, ExtraBio_("Add extra bio for your author.", "authorsy"))), /*#__PURE__*/ExtraBio_React.createElement("div", {
    className: "ea-social-form-list"
  }, (_window = window) !== null && _window !== void 0 && (_window = _window.authorsy) !== null && _window !== void 0 && _window.isPro ? /*#__PURE__*/ExtraBio_React.createElement(author_ExtraBioFormList, {
    inputFields: inputFields,
    setInputFields: setInputFields
  }) : /*#__PURE__*/ExtraBio_React.createElement(components_GoProButton, null))), wp.hooks.applyFilters("extraBioSaveButton")));
}
/* harmony default export */ const author_ExtraBio = (ExtraBio);
;// ./assets/src/admin/pages/author/Update.js
function Update_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return Update_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (Update_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, Update_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, Update_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), Update_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", Update_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), Update_regeneratorDefine2(u), Update_regeneratorDefine2(u, o, "Generator"), Update_regeneratorDefine2(u, n, function () { return this; }), Update_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (Update_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function Update_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } Update_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { Update_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, Update_regeneratorDefine2(e, r, n, t); }
function Update_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function Update_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { Update_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { Update_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function Update_objectDestructuringEmpty(t) { if (null == t) throw new TypeError("Cannot destructure " + t); }
function Update_slicedToArray(r, e) { return Update_arrayWithHoles(r) || Update_iterableToArrayLimit(r, e) || Update_unsupportedIterableToArray(r, e) || Update_nonIterableRest(); }
function Update_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function Update_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return Update_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? Update_arrayLikeToArray(r, a) : void 0; } }
function Update_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function Update_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function Update_arrayWithHoles(r) { if (Array.isArray(r)) return r; }










var Update_authorsy = window.authorsy;
var Update_window$antd = window.antd,
  Update_Tabs = Update_window$antd.Tabs,
  Update_Skeleton = Update_window$antd.Skeleton;
var Update_ = wp.i18n.__;
var Update_React = window.React;
var Update_useEffect = Update_React.useEffect,
  Update_useState = Update_React.useState;
function UpdateAuthor() {
  var _useStateValue = useStateValue(),
    _useStateValue2 = Update_slicedToArray(_useStateValue, 2);
  Update_objectDestructuringEmpty(_useStateValue2[0]);
  var dispatch = _useStateValue2[1];
  var _useSearchParams = useSearchParams(),
    _useSearchParams2 = Update_slicedToArray(_useSearchParams, 1),
    searchParams = _useSearchParams2[0];
  var id = getValidId(searchParams.get("id")) || getValidId(Update_authorsy === null || Update_authorsy === void 0 ? void 0 : Update_authorsy.current_user_id);
  var _useState = Update_useState(false),
    _useState2 = Update_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  Update_useEffect(function () {
    var loadData = /*#__PURE__*/function () {
      var _ref = Update_asyncToGenerator(/*#__PURE__*/Update_regenerator().m(function _callee() {
        var _yield$getSingleAutho, data;
        return Update_regenerator().w(function (_context) {
          while (1) switch (_context.n) {
            case 0:
              setLoading(true);
              _context.n = 1;
              return getSingleAuthorApi(id);
            case 1:
              _yield$getSingleAutho = _context.v;
              data = _yield$getSingleAutho.data;
              dispatch({
                type: actions.SET_AUTHOR,
                payload: data === null || data === void 0 ? void 0 : data.data
              });
              setLoading(false);
            case 2:
              return _context.a(2);
          }
        }, _callee);
      }));
      return function loadData() {
        return _ref.apply(this, arguments);
      };
    }();
    loadData();
    return function () {};
  }, []);
  if (loading) {
    return /*#__PURE__*/Update_React.createElement(Update_Skeleton, {
      active: true
    });
  }
  /**
   * Tabs data
   */
  var tabsData = [{
    label: Update_("Overview", "authorsy"),
    key: "overview",
    children: /*#__PURE__*/Update_React.createElement(author_UpdateGeneralInfo, null)
  }, {
    label: Update_("Social", "authorsy"),
    key: "social",
    children: /*#__PURE__*/Update_React.createElement(author_Social, null)
  }, {
    label: Update_("Extra Bio", "authorsy"),
    key: "extraBio",
    children: /*#__PURE__*/Update_React.createElement(author_ExtraBio, null)
  }, {
    label: Update_("Password & Security", "authorsy"),
    key: "passwordandsecurity",
    children: /*#__PURE__*/Update_React.createElement(author_UpdatePassowrd, null)
  }];
  return /*#__PURE__*/Update_React.createElement("div", {
    className: "author-form-wrapper"
  }, /*#__PURE__*/Update_React.createElement("div", null, /*#__PURE__*/Update_React.createElement(MainPageHeader, {
    className: "mb-60",
    onBack: function onBack() {
      return window.history.back();
    },
    title: Update_("Account Settings", "authorsy")
  })), /*#__PURE__*/Update_React.createElement(Update_Tabs, {
    defaultActiveKey: "overview",
    size: "large",
    className: "authorsy-settings-wrapper authorsy-author-wrapper",
    items: tabsData,
    tabPosition: "left",
    tabBarGutter: "0"
  }));
}
/* harmony default export */ const Update = (UpdateAuthor);
;// ./assets/src/admin/pages/author/Create.js
function Create_typeof(o) { "@babel/helpers - typeof"; return Create_typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function (o) { return typeof o; } : function (o) { return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o; }, Create_typeof(o); }
function Create_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return Create_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (Create_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, Create_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, Create_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), Create_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", Create_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), Create_regeneratorDefine2(u), Create_regeneratorDefine2(u, o, "Generator"), Create_regeneratorDefine2(u, n, function () { return this; }), Create_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (Create_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function Create_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } Create_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { Create_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, Create_regeneratorDefine2(e, r, n, t); }
function Create_ownKeys(e, r) { var t = Object.keys(e); if (Object.getOwnPropertySymbols) { var o = Object.getOwnPropertySymbols(e); r && (o = o.filter(function (r) { return Object.getOwnPropertyDescriptor(e, r).enumerable; })), t.push.apply(t, o); } return t; }
function Create_objectSpread(e) { for (var r = 1; r < arguments.length; r++) { var t = null != arguments[r] ? arguments[r] : {}; r % 2 ? Create_ownKeys(Object(t), !0).forEach(function (r) { Create_defineProperty(e, r, t[r]); }) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : Create_ownKeys(Object(t)).forEach(function (r) { Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r)); }); } return e; }
function Create_defineProperty(e, r, t) { return (r = Create_toPropertyKey(r)) in e ? Object.defineProperty(e, r, { value: t, enumerable: !0, configurable: !0, writable: !0 }) : e[r] = t, e; }
function Create_toPropertyKey(t) { var i = Create_toPrimitive(t, "string"); return "symbol" == Create_typeof(i) ? i : i + ""; }
function Create_toPrimitive(t, r) { if ("object" != Create_typeof(t) || !t) return t; var e = t[Symbol.toPrimitive]; if (void 0 !== e) { var i = e.call(t, r || "default"); if ("object" != Create_typeof(i)) return i; throw new TypeError("@@toPrimitive must return a primitive value."); } return ("string" === r ? String : Number)(t); }
function Create_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function Create_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { Create_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { Create_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function Create_slicedToArray(r, e) { return Create_arrayWithHoles(r) || Create_iterableToArrayLimit(r, e) || Create_unsupportedIterableToArray(r, e) || Create_nonIterableRest(); }
function Create_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function Create_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return Create_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? Create_arrayLikeToArray(r, a) : void 0; } }
function Create_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function Create_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function Create_arrayWithHoles(r) { if (Array.isArray(r)) return r; }


var Create_window$antd = window.antd,
  Create_Button = Create_window$antd.Button,
  Create_Form = Create_window$antd.Form,
  Create_message = Create_window$antd.message,
  Create_Skeleton = Create_window$antd.Skeleton,
  Create_Row = Create_window$antd.Row;
var Create_ = wp.i18n.__;
var Create_window$React = window.React,
  Create_useState = Create_window$React.useState,
  Create_useEffect = Create_window$React.useEffect;


function Create() {
  var _useState = Create_useState(false),
    _useState2 = Create_slicedToArray(_useState, 2),
    loading = _useState2[0],
    setLoading = _useState2[1];
  var _Form$useForm = Create_Form.useForm(),
    _Form$useForm2 = Create_slicedToArray(_Form$useForm, 1),
    form = _Form$useForm2[0];
  var navigate = useNavigate();
  /**
   * On finish method that can handle g create
   * @param {Object} values
   */
  var onFinish = /*#__PURE__*/function () {
    var _ref = Create_asyncToGenerator(/*#__PURE__*/Create_regenerator().m(function _callee(values) {
      var _res$data;
      var res, id;
      return Create_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            setLoading(true);
            _context.n = 1;
            return createAuthor({
              method: "POST",
              data: Create_objectSpread({}, values)
            });
          case 1:
            res = _context.v;
            form.resetFields();
            setLoading(false);
            id = res === null || res === void 0 || (_res$data = res.data) === null || _res$data === void 0 || (_res$data = _res$data.data) === null || _res$data === void 0 ? void 0 : _res$data.id;
            if (id) {
              navigate("/author/update?id=".concat(id));
            }
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function onFinish(_x) {
      return _ref.apply(this, arguments);
    };
  }();

  /**
   * On finish faild method that can handle g create faild
   * @param {Object} values
   */
  var onFinishFailed = function onFinishFailed(errorInfo) {
    Create_message.error(errorInfo);
  };
  if (loading) {
    return /*#__PURE__*/React.createElement(Create_Skeleton, {
      active: true
    });
  }
  return /*#__PURE__*/React.createElement("div", {
    className: "author-form-wrapper"
  }, /*#__PURE__*/React.createElement("div", null, /*#__PURE__*/React.createElement(MainPageHeader, {
    className: "mb-60",
    onBack: function onBack() {
      return window.history.back();
    },
    title: Create_("Back", "authorsy")
  })), /*#__PURE__*/React.createElement("div", {
    className: "ea-container-wrapper"
  }, /*#__PURE__*/React.createElement(Create_Form, {
    className: "ea-form-container",
    form: form,
    name: "author_create_form",
    layout: "vertical",
    autoComplete: "off",
    onFinish: onFinish,
    onFinishFailed: onFinishFailed
  }, /*#__PURE__*/React.createElement(author_FormField, null), /*#__PURE__*/React.createElement(Create_Row, {
    justify: "center"
  }, /*#__PURE__*/React.createElement(Create_Button, {
    type: "primary",
    htmlType: "submit",
    size: "large",
    loading: loading
  }, Create_("Create Author", "authorsy"))))));
}
/* harmony default export */ const author_Create = (Create);
;// ./assets/src/admin/pages/shortcodes/AuthorBoxShortcode.js
function AuthorBoxShortcode_regenerator() { /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): https://github.com/babel/babel/blob/main/packages/babel-helpers/LICENSE */ var e, t, r = "function" == typeof Symbol ? Symbol : {}, n = r.iterator || "@@iterator", o = r.toStringTag || "@@toStringTag"; function i(r, n, o, i) { var c = n && n.prototype instanceof Generator ? n : Generator, u = Object.create(c.prototype); return AuthorBoxShortcode_regeneratorDefine2(u, "_invoke", function (r, n, o) { var i, c, u, f = 0, p = o || [], y = !1, G = { p: 0, n: 0, v: e, a: d, f: d.bind(e, 4), d: function d(t, r) { return i = t, c = 0, u = e, G.n = r, a; } }; function d(r, n) { for (c = r, u = n, t = 0; !y && f && !o && t < p.length; t++) { var o, i = p[t], d = G.p, l = i[2]; r > 3 ? (o = l === n) && (u = i[(c = i[4]) ? 5 : (c = 3, 3)], i[4] = i[5] = e) : i[0] <= d && ((o = r < 2 && d < i[1]) ? (c = 0, G.v = n, G.n = i[1]) : d < l && (o = r < 3 || i[0] > n || n > l) && (i[4] = r, i[5] = n, G.n = l, c = 0)); } if (o || r > 1) return a; throw y = !0, n; } return function (o, p, l) { if (f > 1) throw TypeError("Generator is already running"); for (y && 1 === p && d(p, l), c = p, u = l; (t = c < 2 ? e : u) || !y;) { i || (c ? c < 3 ? (c > 1 && (G.n = -1), d(c, u)) : G.n = u : G.v = u); try { if (f = 2, i) { if (c || (o = "next"), t = i[o]) { if (!(t = t.call(i, u))) throw TypeError("iterator result is not an object"); if (!t.done) return t; u = t.value, c < 2 && (c = 0); } else 1 === c && (t = i["return"]) && t.call(i), c < 2 && (u = TypeError("The iterator does not provide a '" + o + "' method"), c = 1); i = e; } else if ((t = (y = G.n < 0) ? u : r.call(n, G)) !== a) break; } catch (t) { i = e, c = 1, u = t; } finally { f = 1; } } return { value: t, done: y }; }; }(r, o, i), !0), u; } var a = {}; function Generator() {} function GeneratorFunction() {} function GeneratorFunctionPrototype() {} t = Object.getPrototypeOf; var c = [][n] ? t(t([][n]())) : (AuthorBoxShortcode_regeneratorDefine2(t = {}, n, function () { return this; }), t), u = GeneratorFunctionPrototype.prototype = Generator.prototype = Object.create(c); function f(e) { return Object.setPrototypeOf ? Object.setPrototypeOf(e, GeneratorFunctionPrototype) : (e.__proto__ = GeneratorFunctionPrototype, AuthorBoxShortcode_regeneratorDefine2(e, o, "GeneratorFunction")), e.prototype = Object.create(u), e; } return GeneratorFunction.prototype = GeneratorFunctionPrototype, AuthorBoxShortcode_regeneratorDefine2(u, "constructor", GeneratorFunctionPrototype), AuthorBoxShortcode_regeneratorDefine2(GeneratorFunctionPrototype, "constructor", GeneratorFunction), GeneratorFunction.displayName = "GeneratorFunction", AuthorBoxShortcode_regeneratorDefine2(GeneratorFunctionPrototype, o, "GeneratorFunction"), AuthorBoxShortcode_regeneratorDefine2(u), AuthorBoxShortcode_regeneratorDefine2(u, o, "Generator"), AuthorBoxShortcode_regeneratorDefine2(u, n, function () { return this; }), AuthorBoxShortcode_regeneratorDefine2(u, "toString", function () { return "[object Generator]"; }), (AuthorBoxShortcode_regenerator = function _regenerator() { return { w: i, m: f }; })(); }
function AuthorBoxShortcode_regeneratorDefine2(e, r, n, t) { var i = Object.defineProperty; try { i({}, "", {}); } catch (e) { i = 0; } AuthorBoxShortcode_regeneratorDefine2 = function _regeneratorDefine(e, r, n, t) { function o(r, n) { AuthorBoxShortcode_regeneratorDefine2(e, r, function (e) { return this._invoke(r, n, e); }); } r ? i ? i(e, r, { value: n, enumerable: !t, configurable: !t, writable: !t }) : e[r] = n : (o("next", 0), o("throw", 1), o("return", 2)); }, AuthorBoxShortcode_regeneratorDefine2(e, r, n, t); }
function AuthorBoxShortcode_asyncGeneratorStep(n, t, e, r, o, a, c) { try { var i = n[a](c), u = i.value; } catch (n) { return void e(n); } i.done ? t(u) : Promise.resolve(u).then(r, o); }
function AuthorBoxShortcode_asyncToGenerator(n) { return function () { var t = this, e = arguments; return new Promise(function (r, o) { var a = n.apply(t, e); function _next(n) { AuthorBoxShortcode_asyncGeneratorStep(a, r, o, _next, _throw, "next", n); } function _throw(n) { AuthorBoxShortcode_asyncGeneratorStep(a, r, o, _next, _throw, "throw", n); } _next(void 0); }); }; }
function AuthorBoxShortcode_slicedToArray(r, e) { return AuthorBoxShortcode_arrayWithHoles(r) || AuthorBoxShortcode_iterableToArrayLimit(r, e) || AuthorBoxShortcode_unsupportedIterableToArray(r, e) || AuthorBoxShortcode_nonIterableRest(); }
function AuthorBoxShortcode_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function AuthorBoxShortcode_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return AuthorBoxShortcode_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? AuthorBoxShortcode_arrayLikeToArray(r, a) : void 0; } }
function AuthorBoxShortcode_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function AuthorBoxShortcode_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function AuthorBoxShortcode_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var AuthorBoxShortcode_window$React = window.React,
  AuthorBoxShortcode_useState = AuthorBoxShortcode_window$React.useState,
  AuthorBoxShortcode_useEffect = AuthorBoxShortcode_window$React.useEffect;
var AuthorBoxShortcode_window$antd = window.antd,
  AuthorBoxShortcode_Form = AuthorBoxShortcode_window$antd.Form,
  AuthorBoxShortcode_Button = AuthorBoxShortcode_window$antd.Button,
  AuthorBoxShortcode_message = AuthorBoxShortcode_window$antd.message,
  AuthorBoxShortcode_Input = AuthorBoxShortcode_window$antd.Input,
  AuthorBoxShortcode_Radio = AuthorBoxShortcode_window$antd.Radio,
  AuthorBoxShortcode_Tooltip = AuthorBoxShortcode_window$antd.Tooltip;
var AuthorBoxShortcode_ = wp.i18n.__;




function AuthorBoxShortcode() {
  var _useState = AuthorBoxShortcode_useState(false),
    _useState2 = AuthorBoxShortcode_slicedToArray(_useState, 2),
    enableField = _useState2[0],
    setEnableField = _useState2[1];
  var _useState3 = AuthorBoxShortcode_useState([]),
    _useState4 = AuthorBoxShortcode_slicedToArray(_useState3, 2),
    authors = _useState4[0],
    setAuthors = _useState4[1];
  var _useState5 = AuthorBoxShortcode_useState(''),
    _useState6 = AuthorBoxShortcode_slicedToArray(_useState5, 2),
    userIds = _useState6[0],
    setUserIds = _useState6[1];
  var _useState7 = AuthorBoxShortcode_useState(''),
    _useState8 = AuthorBoxShortcode_slicedToArray(_useState7, 2),
    layout = _useState8[0],
    setLayout = _useState8[1];
  var fetchAllData = /*#__PURE__*/function () {
    var _ref = AuthorBoxShortcode_asyncToGenerator(/*#__PURE__*/AuthorBoxShortcode_regenerator().m(function _callee() {
      var _res$data;
      var res;
      return AuthorBoxShortcode_regenerator().w(function (_context) {
        while (1) switch (_context.n) {
          case 0:
            _context.n = 1;
            return getAllAuthors({
              method: "GET",
              params: {
                per_page: -1,
                paged: 1
              }
            });
          case 1:
            res = _context.v;
            setAuthors(res === null || res === void 0 || (_res$data = res.data) === null || _res$data === void 0 || (_res$data = _res$data.data) === null || _res$data === void 0 ? void 0 : _res$data.items);
          case 2:
            return _context.a(2);
        }
      }, _callee);
    }));
    return function fetchAllData() {
      return _ref.apply(this, arguments);
    };
  }();
  AuthorBoxShortcode_useEffect(function () {
    fetchAllData();
  }, []);
  var onFinish = /*#__PURE__*/function () {
    var _ref2 = AuthorBoxShortcode_asyncToGenerator(/*#__PURE__*/AuthorBoxShortcode_regenerator().m(function _callee2(values) {
      return AuthorBoxShortcode_regenerator().w(function (_context2) {
        while (1) switch (_context2.n) {
          case 0:
            setUserIds(values === null || values === void 0 ? void 0 : values.authors);
            setLayout(values === null || values === void 0 ? void 0 : values.layout);
            setEnableField(true);
          case 1:
            return _context2.a(2);
        }
      }, _callee2);
    }));
    return function onFinish(_x) {
      return _ref2.apply(this, arguments);
    };
  }();
  var copyToClipBored = function copyToClipBored(e) {
    navigator.clipboard.writeText("[authorsy-author-box ".concat(userIds ? "user_ids=\"".concat(userIds, "\"") : "", " ").concat(layout ? "layout=\"".concat(layout, "\"") : "", "]"));
    AuthorBoxShortcode_message.success({
      content: "Copied the shortcode",
      style: {
        marginTop: "5vh"
      }
    });
  };
  var styles = [{
    value: "style1",
    label: AuthorBoxShortcode_("Box Style 1", "authorsy"),
    img: style1
  }, {
    value: "style2",
    label: AuthorBoxShortcode_("Box Style 2", "authorsy"),
    img: style2
  }];
  var items = wp.hooks.applyFilters("author_layouts", styles);
  return /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement(AuthorBoxShortcode_Form, {
    layout: "vertical",
    autoComplete: "off",
    onFinish: onFinish
  }, /*#__PURE__*/React.createElement(components_SelectInput, {
    label: AuthorBoxShortcode_("Select Authors", "authorsy"),
    key: "authors",
    name: "authors",
    options: authors,
    showSearch: true,
    allowClear: true,
    placeholder: AuthorBoxShortcode_("Please select the authors", "authorsy"),
    mode: "multiple",
    fieldNames: {
      label: "full_name",
      value: "id"
    },
    filterOption: function filterOption(input, option) {
      var _option$name$toLowerC, _option$name;
      return ((_option$name$toLowerC = option === null || option === void 0 || (_option$name = option.name) === null || _option$name === void 0 ? void 0 : _option$name.toLowerCase()) !== null && _option$name$toLowerC !== void 0 ? _option$name$toLowerC : "").includes(input === null || input === void 0 ? void 0 : input.toLowerCase());
    }
  }), /*#__PURE__*/React.createElement(AuthorBoxShortcode_Form.Item, {
    className: "ea-form-input shortcode-layout-style layouts-style mb-30",
    name: "layout",
    label: AuthorBoxShortcode_("Select Layout", "authorsy"),
    labelCol: {
      span: 24
    }
  }, /*#__PURE__*/React.createElement(AuthorBoxShortcode_Radio.Group, {
    className: "ea-layout"
  }, items === null || items === void 0 ? void 0 : items.map(function (item) {
    return /*#__PURE__*/React.createElement(AuthorBoxShortcode_Radio.Button, {
      key: item.value,
      value: item.value
    }, /*#__PURE__*/React.createElement(AuthorBoxShortcode_Tooltip, {
      title: /*#__PURE__*/React.createElement("img", {
        width: "100%",
        src: item.img,
        alt: item.label
      })
    }, item.label));
  }))), /*#__PURE__*/React.createElement(AuthorBoxShortcode_Button, {
    type: "primary",
    htmlType: "submit",
    size: "large",
    className: "mb-20"
  }, AuthorBoxShortcode_("Generate Shortcode", "authorsy")), enableField && /*#__PURE__*/React.createElement("div", {
    onClick: copyToClipBored,
    style: {
      cursor: "pointer"
    }
  }, /*#__PURE__*/React.createElement(AuthorBoxShortcode_Form.Item, {
    className: "ea-input",
    name: "copy-shortcode",
    tooltip: AuthorBoxShortcode_("Copy the shortcode and paste where you want to show", "authorsy")
  }, /*#__PURE__*/React.createElement(AuthorBoxShortcode_Input, {
    addonAfter: "Copy",
    readOnly: true,
    defaultValue: "[authorsy-author-box ".concat(userIds ? "user_ids=\"".concat(userIds, "\"") : "", " ").concat(layout ? "layout=\"".concat(layout, "\"") : "", "]"),
    size: "large"
  })))));
}
;// ./assets/src/admin/pages/shortcodes/LikeDislikeShortcode.js
var LikeDislikeShortcode_window$React = window.React,
  LikeDislikeShortcode_useState = LikeDislikeShortcode_window$React.useState,
  LikeDislikeShortcode_useEffect = LikeDislikeShortcode_window$React.useEffect;
var LikeDislikeShortcode_window$antd = window.antd,
  LikeDislikeShortcode_Form = LikeDislikeShortcode_window$antd.Form,
  LikeDislikeShortcode_Button = LikeDislikeShortcode_window$antd.Button,
  LikeDislikeShortcode_message = LikeDislikeShortcode_window$antd.message,
  LikeDislikeShortcode_Input = LikeDislikeShortcode_window$antd.Input,
  LikeDislikeShortcode_Radio = LikeDislikeShortcode_window$antd.Radio,
  LikeDislikeShortcode_Tooltip = LikeDislikeShortcode_window$antd.Tooltip;
var LikeDislikeShortcode_ = wp.i18n.__;

function LikeDislikeShortcode() {
  var copyToClipBored = function copyToClipBored(e) {
    navigator.clipboard.writeText("[authorsy-like-dislike]");
    LikeDislikeShortcode_message.success({
      content: "Copied the shortcode",
      style: {
        marginTop: "5vh"
      }
    });
  };
  return /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement("div", {
    onClick: copyToClipBored,
    style: {
      cursor: "pointer"
    }
  }, /*#__PURE__*/React.createElement(LikeDislikeShortcode_Form.Item, {
    className: "ea-input",
    name: "copy-shortcode",
    tooltip: LikeDislikeShortcode_("Copy the shortcode and paste where you want to show ", "authorsy")
  }, /*#__PURE__*/React.createElement(LikeDislikeShortcode_Input, {
    addonAfter: "Copy",
    readOnly: true,
    defaultValue: "[authorsy-like-dislike post_id=\"\"]",
    size: "large"
  }))));
}
;// ./assets/src/admin/pages/shortcodes/index.js
function shortcodes_slicedToArray(r, e) { return shortcodes_arrayWithHoles(r) || shortcodes_iterableToArrayLimit(r, e) || shortcodes_unsupportedIterableToArray(r, e) || shortcodes_nonIterableRest(); }
function shortcodes_nonIterableRest() { throw new TypeError("Invalid attempt to destructure non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method."); }
function shortcodes_unsupportedIterableToArray(r, a) { if (r) { if ("string" == typeof r) return shortcodes_arrayLikeToArray(r, a); var t = {}.toString.call(r).slice(8, -1); return "Object" === t && r.constructor && (t = r.constructor.name), "Map" === t || "Set" === t ? Array.from(r) : "Arguments" === t || /^(?:Ui|I)nt(?:8|16|32)(?:Clamped)?Array$/.test(t) ? shortcodes_arrayLikeToArray(r, a) : void 0; } }
function shortcodes_arrayLikeToArray(r, a) { (null == a || a > r.length) && (a = r.length); for (var e = 0, n = Array(a); e < a; e++) n[e] = r[e]; return n; }
function shortcodes_iterableToArrayLimit(r, l) { var t = null == r ? null : "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"]; if (null != t) { var e, n, i, u, a = [], f = !0, o = !1; try { if (i = (t = t.call(r)).next, 0 === l) { if (Object(t) !== t) return; f = !1; } else for (; !(f = (e = i.call(t)).done) && (a.push(e.value), a.length !== l); f = !0); } catch (r) { o = !0, n = r; } finally { try { if (!f && null != t["return"] && (u = t["return"](), Object(u) !== u)) return; } finally { if (o) throw n; } } return a; } }
function shortcodes_arrayWithHoles(r) { if (Array.isArray(r)) return r; }
var shortcodes_React = window.React;
var shortcodes_useState = shortcodes_React.useState;
var shortcodes_ = wp.i18n.__;

var shortcodes_window$antd = window.antd,
  shortcodes_Row = shortcodes_window$antd.Row,
  shortcodes_Col = shortcodes_window$antd.Col,
  shortcodes_Typography = shortcodes_window$antd.Typography,
  shortcodes_Button = shortcodes_window$antd.Button,
  shortcodes_Modal = shortcodes_window$antd.Modal;
var shortcodes_Title = shortcodes_Typography.Title,
  shortcodes_Text = shortcodes_Typography.Text;




var Shortcodes = function Shortcodes() {
  var _window;
  var _useState = shortcodes_useState(null),
    _useState2 = shortcodes_slicedToArray(_useState, 2),
    openModalType = _useState2[0],
    setOpenModalType = _useState2[1];
  var proActive = ((_window = window) === null || _window === void 0 || (_window = _window.authorsy) === null || _window === void 0 ? void 0 : _window.isPro) == true ? false : true;
  var showModal = function showModal(type) {
    setOpenModalType(type);
  };
  var handleCancel = function handleCancel() {
    setOpenModalType(null);
  };
  var data = [{
    id: 1,
    title: shortcodes_("Authorbox Shortcode", 'authorsy'),
    subtext: shortcodes_("Generate Author box shortcode", 'authorsy'),
    type: 'authorBox',
    content: /*#__PURE__*/shortcodes_React.createElement(AuthorBoxShortcode, null),
    isPro: false
  }, {
    id: 2,
    title: shortcodes_("Like Dislike Box Shortcode", 'authorsy'),
    subtext: shortcodes_("Generate Like Dislike box shortcode", 'authorsy'),
    type: 'likeDislikeBox',
    content: /*#__PURE__*/shortcodes_React.createElement(LikeDislikeShortcode, null),
    isPro: false
  }, {
    id: 3,
    title: shortcodes_("Top Voted Post Shortcode", 'authorsy'),
    subtext: shortcodes_("Generate Like Dislike box shortcode", 'authorsy'),
    type: 'topVoted',
    content: wp.hooks.applyFilters('authorsyShortcodeTopVoted', /*#__PURE__*/shortcodes_React.createElement(components_GoProButton, null)),
    isPro: proActive
  }];
  return /*#__PURE__*/shortcodes_React.createElement(shortcodes_React.Fragment, null, /*#__PURE__*/shortcodes_React.createElement(MainPageHeader, {
    className: "mb-60",
    title: shortcodes_("Shortcodes", "authorsy")
  }), /*#__PURE__*/shortcodes_React.createElement("div", {
    className: "authorsy-shortcodes-wrapper authorsy-settings-wrapper"
  }, /*#__PURE__*/shortcodes_React.createElement(shortcodes_Row, {
    gutter: [30, 15]
  }, /*#__PURE__*/shortcodes_React.createElement(shortcodes_Col, {
    xs: 24,
    md: 16
  }, /*#__PURE__*/shortcodes_React.createElement("div", {
    className: "authorsy-shortcodes"
  }, data === null || data === void 0 ? void 0 : data.map(function (item) {
    return /*#__PURE__*/shortcodes_React.createElement(shortcodes_Row, {
      gutter: [0, 15],
      className: "general-sitting mb-20",
      key: item === null || item === void 0 ? void 0 : item.id,
      align: "middle"
    }, /*#__PURE__*/shortcodes_React.createElement(shortcodes_Col, {
      xs: 24,
      md: 16
    }, /*#__PURE__*/shortcodes_React.createElement(shortcodes_Title, {
      level: 5,
      className: "mb-0"
    }, item === null || item === void 0 ? void 0 : item.title), /*#__PURE__*/shortcodes_React.createElement(shortcodes_Text, {
      type: "secondary"
    }, item === null || item === void 0 ? void 0 : item.subtext)), /*#__PURE__*/shortcodes_React.createElement(shortcodes_Col, {
      xs: 24,
      md: 8,
      className: "mb-0 text-right"
    }, (item === null || item === void 0 ? void 0 : item.isPro) === true ? /*#__PURE__*/shortcodes_React.createElement(components_GoProButton, null) : /*#__PURE__*/shortcodes_React.createElement(shortcodes_Button, {
      type: "primary",
      onClick: function onClick() {
        return showModal(item.type);
      }
    }, shortcodes_("Generate", "authorsy")), /*#__PURE__*/shortcodes_React.createElement(shortcodes_Modal, {
      onCancel: handleCancel,
      title: item === null || item === void 0 ? void 0 : item.title,
      footer: null,
      open: openModalType === item.type
    }, item === null || item === void 0 ? void 0 : item.content)));
  }))), /*#__PURE__*/shortcodes_React.createElement(shortcodes_Col, {
    xs: 24,
    md: 8,
    className: "powerfull-theme"
  }, /*#__PURE__*/shortcodes_React.createElement(components_PluginSidebar, null)))));
};
/* harmony default export */ const shortcodes = (Shortcodes);
;// ./assets/src/admin/router.js







var router_applyFilters = wp.hooks.applyFilters;
var routerList = [{
  path: "/author",
  element: /*#__PURE__*/React.createElement(author, null),
  children: [{
    path: "",
    element: /*#__PURE__*/React.createElement(author_AuthorList, null)
  }, {
    path: "create-new",
    element: /*#__PURE__*/React.createElement(author_Create, null)
  }, {
    path: "update",
    element: /*#__PURE__*/React.createElement(Update, null)
  }]
}, {
  path: "/settings",
  element: /*#__PURE__*/React.createElement(settings, null)
}, {
  path: "/shortcodes",
  element: /*#__PURE__*/React.createElement(shortcodes, null)
}];
var routerLists = router_applyFilters("authorsy_router", routerList, {
  Outlet: Outlet,
  useNavigate: useNavigate,
  useSearchParams: useSearchParams,
  useParams: useParams
});
var router = createHashRouter(routerLists);
/* harmony default export */ const admin_router = (router);
;// ./assets/src/admin/components/Spinner.js
var Spinner_antd = antd,
  Spinner_Alert = Spinner_antd.Alert,
  Spin = Spinner_antd.Spin;
var Spinner_React = window.React;
function Spinner(_ref) {
  var tip = _ref.tip,
    msg = _ref.msg,
    desc = _ref.desc,
    type = _ref.type,
    wrapperClassName = _ref.wrapperClassName;
  return /*#__PURE__*/Spinner_React.createElement(Spin, {
    className: "tt-loader-spinner",
    tip: tip,
    wrapperClassName: wrapperClassName
  }, msg && desc && /*#__PURE__*/Spinner_React.createElement(Spinner_Alert, {
    message: msg,
    description: desc,
    type: type
  }));
}
/* harmony default export */ const components_Spinner = (Spinner);
;// ./assets/src/admin/app.js
var app_React = window.React;
var Suspense = app_React.Suspense,
  app_useEffect = app_React.useEffect;
var app_ = wp.i18n.__;




var App = function App() {
  return /*#__PURE__*/app_React.createElement(provider, null, /*#__PURE__*/app_React.createElement(Suspense, {
    fallback: /*#__PURE__*/app_React.createElement(components_Spinner, {
      tip: app_("Loading...", "authorsy"),
      type: "info",
      size: "large",
      wrapperClassName: "tt-spinner-wrapper"
    })
  }, /*#__PURE__*/app_React.createElement(dist_RouterProvider, {
    router: admin_router
  })));
};
/* harmony default export */ const app = (App);
;// ./assets/src/admin/utils/admin-menu.js
/**
 * As we are using hash based navigation, hack fix
 * to highlight the current selected menu
 *
 * Requires jQuery
 */
function menuFix(slug) {
  var $ = jQuery;
  var menuRoot = $('#toplevel_page_' + slug);
  var currentUrl = window.location.href;
  var currentPath = currentUrl.substr(currentUrl.indexOf('admin.php'));
  menuRoot.on('click', 'a', function () {
    var self = $(this);
    $('ul.wp-submenu li', menuRoot).removeClass('current');
    if (self.hasClass('wp-has-submenu')) {
      $('li.wp-first-item', menuRoot).addClass('current');
    } else {
      self.parents('li').addClass('current');
    }
  });
  $('ul.wp-submenu a', menuRoot).each(function (index, el) {
    if ($(el).attr('href') === currentPath) {
      $(el).parent().addClass('current');
      return;
    }
  });
  $('ul.wp-submenu a', menuRoot).each(function (index, el) {
    if ($(el).text() === 'Go Pro') {
      $(el).parent().addClass('tt-go-pro-link');
      return;
    }
  });
}
/* harmony default export */ const admin_menu = (menuFix);
;// ./assets/src/admin/index.js
var admin_React = window.React;
var admin_ReactDOM = window.ReactDOM;
var ReactVersion = admin_React.version;


var rootContainer = document.getElementById("authorsy_dashboard");
var root = admin_ReactDOM.createRoot(rootContainer);
if (root) {
  root.render(/*#__PURE__*/admin_React.createElement(admin_React.StrictMode, null, /*#__PURE__*/admin_React.createElement(app, null)));
}
admin_menu("authorsy");
;// ./assets/src/dashboard.js

/******/ })()
;