package javascript

import (
	"fmt"
	"strings"

	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/dependency"
)

func packageLockDependencySpecifier(p pkg.Package) dependency.Specification {
	meta, ok := p.Metadata.(pkg.NpmPackageLockEntry)
	if !ok {
		log.Tracef("cataloger failed to extract package lock metadata for package %+v", p.Name)
		return dependency.Specification{}
	}

	provides := []string{p.Name}

	var requires []string
	seen := make(map[string]struct{})
	addRequire := func(req string) {
		if _, ok := seen[req]; ok {
			return
		}
		seen[req] = struct{}{}
		requires = append(requires, req)
	}
	appendRequires := func(deps map[string]string) {
		for name, dependencySpecifier := range deps {
			purl, err := packageurl.FromString(strings.ReplaceAll(dependencySpecifier, "npm:", "pkg:npm/"))
			if err == nil {
				// if the package url is valid, include the name from the package url since this is likely an alias
				addRequire(fmt.Sprintf("%s/%s", purl.Namespace, purl.Name))
			}

			addRequire(name)
		}
	}

	appendRequires(meta.Dependencies)
	appendRequires(meta.OptionalDependencies)
	appendRequires(meta.PeerDependencies)

	return dependency.Specification{
		ProvidesRequires: dependency.ProvidesRequires{
			Provides: provides,
			Requires: requires,
		},
	}
}

func pnpmLockDependencySpecifier(p pkg.Package) dependency.Specification {
	meta, ok := p.Metadata.(pkg.PnpmLockEntry)
	if !ok {
		log.Tracef("cataloger failed to extract pnpm lock metadata for package %+v", p.Name)
		return dependency.Specification{}
	}

	provides := []string{p.Name}

	var requires []string

	for name := range meta.Dependencies {
		requires = append(requires, name)
	}
	return dependency.Specification{
		ProvidesRequires: dependency.ProvidesRequires{
			Provides: provides,
			Requires: requires,
		},
	}
}

func yarnLockDependencySpecifier(p pkg.Package) dependency.Specification {
	meta, ok := p.Metadata.(pkg.YarnLockEntry)
	if !ok {
		log.Tracef("cataloger failed to extract yarn lock metadata for package %+v", p.Name)
		return dependency.Specification{}
	}

	provides := []string{p.Name}

	var requires []string

	for name := range meta.Dependencies {
		requires = append(requires, name)
	}
	return dependency.Specification{
		ProvidesRequires: dependency.ProvidesRequires{
			Provides: provides,
			Requires: requires,
		},
	}
}

func bunLockDependencySpecifier(p pkg.Package) dependency.Specification {
	meta, ok := p.Metadata.(pkg.BunLockEntry)
	if !ok {
		log.Tracef("cataloger failed to extract bun lock metadata for package %+v", p.Name)
		return dependency.Specification{}
	}

	provides := []string{p.Name}

	var requires []string

	for name := range meta.Dependencies {
		requires = append(requires, name)
	}
	for name := range meta.OptionalDependencies {
		requires = append(requires, name)
	}
	return dependency.Specification{
		ProvidesRequires: dependency.ProvidesRequires{
			Provides: provides,
			Requires: requires,
		},
	}
}
