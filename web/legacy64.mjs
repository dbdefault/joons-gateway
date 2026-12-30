import {MAX_REQUEST_BYTES, contentLimitError, requestBodyError, webWriteHint} from "./feedback.mjs";

// The legacy route installs this parser after its existing bearer middleware.
export function mcpBodyParser(express) {
  const parse = express.json({limit: MAX_REQUEST_BYTES});
  return (req, res, next) => parse(req, res, error => {
    if (!error) return next();
    if (error.type === "entity.too.large") return res.status(413).json(requestBodyError(true));
    if (error.type === "entity.parse.failed") return res.status(400).json(requestBodyError(false));
    return next(error);
  });
}

export function withWriteLimits(catalog) {
  const tools = catalog.tools.map(tool => {
    const hint = webWriteHint(tool.name);
    const original = tool.description ?? "";
    if (!hint || original.endsWith(hint)) return tool;
    return {...tool, description: original + hint};
  });
  return {...catalog, tools};
}

// Resolve the category first so the cap applies to the actual downstream tool.
export function rejectOversizeWrite(name, args) {
  const error = contentLimitError(name, args?.content);
  if (!error) return null;
  const detail = {...error, reason_code:error.error_code};
  return {
    isError:true,
    structuredContent:detail,
    content:[{type:"text", text:JSON.stringify(detail)}]
  };
}
