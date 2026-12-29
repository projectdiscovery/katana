// This file contains utility JS functions that are utilised by
// the main crawling JS code to perform actions.
(function initUtilityFunctions() {
    // getElementAttributes returns the attributes of an element
    window.getElementAttributes = function (element) {
      const attrs = {};
      for (let attr of element.attributes) {
        attrs[attr.name] = attr.value;
      }
      return attrs;
    };
  
    // _elementDataFromElement returns the data for an element
    window._elementDataFromElement = function (el) {
      return {
        tagName: el.tagName,
        id: el.id,
        classes: typeof el.className === 'string' ? el.className : Array.from(el.classList).join(' '),
        attributes: window.getElementAttributes(el),
        href: typeof el.href === 'string' ? el.href : (el.getAttribute('href') || ''),
        hidden: el.hidden,
        disabled: typeof el.matches === 'function' ? el.matches(':disabled') : false,
        outerHTML: el.outerHTML,
        name: el.name,
        type: el.type,
        value: el.value != null ? String(el.value) : '',
        textContent: el.textContent.trim(),
        xpath: window.getXPath(el),
        cssSelector: window.getCssPath(el),
        // an element inside a shadow root is not reachable from the document,
        // so the caller has to tell it apart from one the page holds
        shadowRoot: !!(el.getRootNode && el.getRootNode() !== document),
        shadowPath: (el.getRootNode && el.getRootNode() !== document) ? window.getShadowPath(el) : '',

      };
    };

    // _childIndexChain returns the position of an element inside its root, as
    // the index of each of its ancestors among that parent's children.
    window._childIndexChain = function (root, el) {
      const chain = [];
      let node = el;
      while (node && node.parentNode && node !== root) {
        const parent = node.parentNode;
        let index = 0;
        for (const child of parent.children) {
          if (child === node) {
            break;
          }
          index++;
        }
        chain.unshift(index);
        node = parent;
      }
      return chain.join(',');
    };

    // getShadowPath returns the way back to an element inside a shadow root.
    // XPath does not reach into a shadow root, so a level is either the XPath
    // of a host in the document or the index chain of an element in the root
    // above it, and the steps alternate down to the element.
    window.getShadowPath = function (el) {
      const steps = [];
      let node = el;
      while (node) {
        const root = node.getRootNode ? node.getRootNode() : null;
        if (!root || root.nodeType === Node.DOCUMENT_NODE) {
          steps.unshift('x:' + window.getXPath(node));
          break;
        }
        steps.unshift('i:' + window._childIndexChain(root, node));
        node = root.host;
      }
      return steps.join('\u0001');
    };

    // _resolveShadowPath walks a shadow path from the document, entering each
    // open root on the way.
    window._resolveShadowPath = function (path) {
      const steps = String(path).split('\u0001');
      let root = document;
      let el = null;
      for (let i = 0; i < steps.length; i++) {
        const step = steps[i];
        if (step.startsWith('x:')) {
          el = document
            .evaluate(step.slice(2), document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null)
            .singleNodeValue;
        } else {
          el = root;
          for (const part of step.slice(2).split(',')) {
            if (part === '') {
              continue;
            }
            el = el && el.children ? el.children[Number(part)] : null;
            if (!el) {
              return null;
            }
          }
        }
        if (!el) {
          return null;
        }
        if (i < steps.length - 1) {
          if (!el.shadowRoot) {
            return null;
          }
          root = el.shadowRoot;
        }
      }
      return el;
    };

    // clickShadowPath clicks the element a shadow path names, which an XPath
    // from the document cannot reach.
    window.clickShadowPath = function (path) {
      const el = window._resolveShadowPath(path);
      if (!el) {
        return false;
      }
      el.click();
      return true;
    };

    // getAllElements returns all the elements for a query
    // selector on the page
    // _closestAcrossShadowRoots is closest() that keeps looking past a shadow
    // boundary, where closest() stops: an excluded ancestor of a host excludes
    // the control inside its root too.
    window._closestAcrossShadowRoots = function (el, selector) {
      for (let node = el; node; ) {
        const hit = node.closest && node.closest(selector);
        if (hit) return hit;
        const root = node.getRootNode ? node.getRootNode() : null;
        node = root && root.host ? root.host : null;
      }
      return null;
    };

    // _queryWithShadowRoots returns the elements a selector matches in the
    // document and in every open shadow root below it, so a page built out of
    // components offers its links, controls and forms like any other. A closed
    // root stays out of reach, as it is for the page's own scripts.
    window._queryWithShadowRoots = function (root, selector, found) {
      for (const el of root.querySelectorAll(selector)) {
        found.push(el);
      }
      for (const host of root.querySelectorAll('*')) {
        if (host.shadowRoot) {
          window._queryWithShadowRoots(host.shadowRoot, selector, found);
        }
      }
      return found;
    };

    window.getAllElements = function (selector) {
      try {
        return window._queryWithShadowRoots(document, selector, []).map((el) => _elementDataFromElement(el));
      } catch (_) {
        return [];
      }
    };

    window.getInteractiveElements = function (selector, exclude) {
      return window._queryWithShadowRoots(document, selector, [])
        .filter((el) => !exclude || !el.closest(exclude))
        .map((el) => _elementDataFromElement(el));
    };

    window.getClickListenerElements = function () {
      const elements = (window.__eventListeners || [])
        .filter((listener) => listener.type === 'click' && listener.element)
        .map((listener) => listener.element);
      for (const el of document.querySelectorAll('*')) {
        if (el !== document.body && el !== document.documentElement && typeof el.onclick === 'function') {
          elements.push(_elementDataFromElement(el));
        }
      }
      return elements;
    };

    window.getElementFromXPath = function (xpath) {
      try {
        const element = document
          .evaluate(xpath, document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null)
          .singleNodeValue;
        return element ? _elementDataFromElement(element) : null;
      } catch (_) {
        return null;
      }
    }
  
    // getAllElementsWithEventListeners returns all the elements
    // on the page along with their event listeners
    // TODO: Is it optimized? or do we need to do something else?
    window.getAllElementsWithEventListeners = function () {
      const elements = document.querySelectorAll("*");
      const elementsWithListeners = [];
      for (let el of elements) {
        const listeners = getEventListeners(el);
        if (listeners && listeners.length) {
          elementsWithListeners.push({
            element: _elementDataFromElement(el),
            listeners: listeners,
          });
        }
      }
      return elementsWithListeners;
    };
  
    // getEventListeners returns all the event listeners
    // attached to an element
    function getEventListeners(element) {
      const listeners = [];
      for (let event in element) {
        if (event.startsWith("on")) {
          const listener = element[event];
          if (typeof listener === "function") {
            listeners.push({
              type: event,
              listener: listener.toString(),
            });
          }
        }
      }
      return listeners;
    }
  
    // A form field named id, action or method shadows that form property,
    // so read them from the prototype, as the browser does on submit.
    function formProperty(form, name) {
      if (!(form instanceof HTMLFormElement)) return form[name];
      return Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, name).get.call(form);
    }

    // getAllForms returns all the forms on the page
    // along with their elements
    window.getAllForms = function () {
      // a component page keeps its form inside a shadow root, where a document
      // query never finds it
      const allForms = window._queryWithShadowRoots(document, "form, div.form", []);
      return allForms.map((form) => {
        // a form can carry a control named getRootNode, which shadows the
        // method on the form object and throws when it is called through the
        // form; the prototype's own answers for every form
        const root = Node.prototype.getRootNode.call(form);
        return {
          tagName: form.tagName,
          id: form.getAttribute('id') || '',
          classes: typeof form.className === 'string' ? form.className : Array.from(form.classList).join(' '),
          attributes: window.getElementAttributes(form),
          outerHTML: form.outerHTML,
          action: formProperty(form, 'action') ? String(formProperty(form, 'action')) : '',
          method: formProperty(form, 'method'),
          xpath: window.getXPath(form),
          cssSelector: window.getCssPath(form),
          shadowRoot: root !== document,
          shadowPath: root !== document ? window.getShadowPath(form) : '',
          elements: form.elements ?
            Array.from(form.elements).map((el) => _elementDataFromElement(el)) :
            Array.from(form.querySelectorAll('input, select, textarea, button')).map((el) => _elementDataFromElement(el))
        };
      });
    };
  
    // Copyright (C) Chrome Authors
    // The below code is part of the Chrome DevTools project
    // and is adapted from there.
  
    // Utility to get the CSS selector path for an element.
    window.getCssPath = function (node, optimized = false) {
      if (node.nodeType !== Node.ELEMENT_NODE) return "";
  
      const steps = [];
      let contextNode = node;
      while (contextNode) {
        const step = window._cssPathStep(
          contextNode,
          optimized,
          contextNode === node
        );
        if (!step) break; // Error - bail out early.
        steps.push(step.value);
        if (step.optimized) break;
        contextNode = contextNode.parentNode;
      }
  
      steps.reverse();
      return steps.join(" > ");
    };
  
    // Utility to get the XPath for an element.
    window.getXPath = function (node, optimized = false) {
      if (node.nodeType === Node.DOCUMENT_NODE) return "/";
  
      const steps = [];
      let contextNode = node;
      while (contextNode) {
        const step = window._xPathValue(contextNode, optimized);
        if (!step) break; // Error - bail out early.
        steps.push(step.value);
        if (step.optimized) break;
        contextNode = contextNode.parentNode;
      }
  
      steps.reverse();
      return (steps.length && steps[0].optimized ? "" : "/") + steps.join("/");
    };
  
    // Helper to create a step in the CSS path.
    window._cssPathStep = function (node, optimized, isTargetNode) {
      if (node.nodeType !== Node.ELEMENT_NODE) return null;
  
      const id = node.getAttribute("id");
      if (optimized) {
        if (id) return {
          value: `#${window.escapeIdentifierIfNeeded(id)}`,
          optimized: true,
        };
        const nodeNameLower = node.nodeName.toLowerCase();
        if (
          nodeNameLower === "body" ||
          nodeNameLower === "head" ||
          nodeNameLower === "html"
        )
          return { value: node.nodeName, optimized: true };
      }
      const nodeName = node.nodeName;
  
      if (id) return {
        value: `${nodeName}#${window.escapeIdentifierIfNeeded(id)}`,
        optimized: true,
      };
      const parent = node.parentNode;
      if (!parent || parent.nodeType === Node.DOCUMENT_NODE)
        return { value: nodeName, optimized: true };
  
      const prefixedOwnClassNamesArray = window.prefixedElementClassNames(node);
      let needsClassNames = false;
      let needsNthChild = false;
      let ownIndex = -1;
      let elementIndex = -1;
      const siblings = parent.children;
      for (
        let i = 0;
        (ownIndex === -1 || !needsNthChild) && i < siblings.length;
        ++i
      ) {
        const sibling = siblings[i];
        if (sibling.nodeType !== Node.ELEMENT_NODE) continue;
        elementIndex += 1;
        if (sibling === node) {
          ownIndex = elementIndex;
          continue;
        }
        if (needsNthChild) continue;
        if (sibling.nodeName.toLowerCase() !== nodeName.toLowerCase()) continue;
  
        needsClassNames = true;
        const ownClassNames = new Set(prefixedOwnClassNamesArray);
        if (!ownClassNames.size) {
          needsNthChild = true;
          continue;
        }
        const siblingClassNamesArray = window.prefixedElementClassNames(sibling);
        for (let j = 0; j < siblingClassNamesArray.length; ++j) {
          const siblingClass = siblingClassNamesArray[j];
          if (!ownClassNames.has(siblingClass)) continue;
          ownClassNames.delete(siblingClass);
          if (!ownClassNames.size) {
            needsNthChild = true;
            break;
          }
        }
      }
  
      let result = nodeName;
      if (
        isTargetNode &&
        nodeName.toLowerCase() === "input" &&
        node.getAttribute("type") &&
        !node.getAttribute("id") &&
        !node.getAttribute("class")
      )
        result += '[type="' + node.getAttribute("type") + '"]';
      if (needsNthChild) {
        result += `:nth-child(${ownIndex + 1})`;
      } else if (needsClassNames) {
        for (const prefixedName of prefixedOwnClassNamesArray)
          result += "." + window.escapeIdentifierIfNeeded(prefixedName.substr(1));
      }
  
      return { value: result, optimized: false };
    };
  
    // Helper to get class names prefixed with '$' for mapping purposes.
    window.prefixedElementClassNames = function (node) {
      const classAttribute = node.getAttribute("class");
      if (!classAttribute) return [];
  
      return classAttribute
        .split(/\s+/g)
        .filter(Boolean)
        .map(function (name) {
          return "$" + name;
        });
    };
  
    // Helper to escape identifiers for use in CSS selectors.
    window.escapeIdentifierIfNeeded = function (ident) {
      if (window.isCSSIdentifier(ident)) return ident;
      const shouldEscapeFirst = /^(?:[0-9]|-[0-9-]?)/.test(ident);
      const lastIndex = ident.length - 1;
      return ident.replace(/./g, function (c, i) {
        return (shouldEscapeFirst && i === 0) || !window.isCSSIdentChar(c)
          ? window.escapeAsciiChar(c, i === lastIndex)
          : c;
      });
    };
  
    // Helper to determine if a character is valid in a CSS identifier.
    window.isCSSIdentChar = function (c) {
      if (/[a-zA-Z0-9_-]/.test(c)) return true;
      return c.charCodeAt(0) >= 0xa0;
    };
  
    // Helper to determine if a string is a valid CSS identifier.
    window.isCSSIdentifier = function (value) {
      return /^-{0,2}[a-zA-Z_][a-zA-Z0-9_-]*$/.test(value);
    };
  
    // Helper to escape ASCII characters for use in CSS selectors.
    window.escapeAsciiChar = function (c, isLast) {
      return (
        "\\" + c.charCodeAt(0).toString(16).padStart(2, "0") + (isLast ? "" : " ")
      );
    };
  
    // Helper to get the XPath step for a node.
    window._xPathValue = function (node, optimized) {
      let ownValue;
      const ownIndex = window._xPathIndex(node);
      if (ownIndex === -1) return null;
  
      switch (node.nodeType) {
        case Node.ELEMENT_NODE:
          if (optimized && node.getAttribute("id"))
            return {
              value: `//*[@id="${node.getAttribute("id")}"]`,
              optimized: true,
            };
          ownValue = node.localName;
          break;
        case Node.ATTRIBUTE_NODE:
          ownValue = "@" + node.nodeName;
          break;
        case Node.TEXT_NODE:
        case Node.CDATA_SECTION_NODE:
          ownValue = "text()";
          break;
        case Node.PROCESSING_INSTRUCTION_NODE:
          ownValue = "processing-instruction()";
          break;
        case Node.COMMENT_NODE:
          ownValue = "comment()";
          break;
        case Node.DOCUMENT_NODE:
          ownValue = "";
          break;
        default:
          ownValue = "";
          break;
      }
  
      if (ownIndex > 0) ownValue += `[${ownIndex}]`;
  
      return { value: ownValue, optimized: node.nodeType === Node.DOCUMENT_NODE };
    };
  
    // Helper to get the XPath index for a node.
    window._xPathIndex = function (node) {
      function areNodesSimilar(left, right) {
        if (left === right) return true;
  
        if (
          left.nodeType === Node.ELEMENT_NODE &&
          right.nodeType === Node.ELEMENT_NODE
        )
          return left.localName === right.localName;
  
        if (left.nodeType === right.nodeType) return true;
  
        const leftType =
          left.nodeType === Node.CDATA_SECTION_NODE
            ? Node.TEXT_NODE
            : left.nodeType;
        const rightType =
          right.nodeType === Node.CDATA_SECTION_NODE
            ? Node.TEXT_NODE
            : right.nodeType;
        return leftType === rightType;
      }
  
      const siblings = node.parentNode ? node.parentNode.children : null;
      if (!siblings) return 0;
      let hasSameNamedElements = false;
      for (let i = 0; i < siblings.length; ++i) {
        if (areNodesSimilar(node, siblings[i]) && siblings[i] !== node) {
          hasSameNamedElements = true;
          break;
        }
      }
      if (!hasSameNamedElements) return 0;
      let ownIndex = 1;
      for (let i = 0; i < siblings.length; ++i) {
        if (areNodesSimilar(node, siblings[i])) {
          if (siblings[i] === node) return ownIndex;
          ++ownIndex;
        }
      }
      return -1;
    };
  })();
