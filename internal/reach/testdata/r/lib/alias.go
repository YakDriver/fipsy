package lib

var registry = map[string]func(){}

// alias shares registry's storage, so a store through it is a store into
// registry.
var alias = registry

func init() { alias["x"] = fromAlias }

func fromAlias() {}

// RunRegistry reads registry, not alias.
func RunRegistry() { registry["x"]() }

var replaced func()

// Replace replaces replaced, which nothing reads.
func Replace() { replaced = inReplaced }

func inReplaced() {}
