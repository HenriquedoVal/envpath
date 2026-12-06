# This script uses Microsoft.CoreUtils' touch

commonflags = -Fe$(dirname)\ -Fo$(dirname)\ -MD -FS
clflags = -Zi -fsanitize=address
dotnetflags = --nologo -o psmod_build

all: cli dll psmod

release: clflags = -O2 -GL -Ob3 -DNDEBUG
release: dotnetflags += -c Release
release: all


cli: dirname = cli
cli: envpath_cli.c envpath.c envpath.h
	(if not exist $(dirname) mkdir $(dirname)) && \
	cl $(clflags) $(commonflags) envpath.c envpath_cli.c && \
	touch $(dirname)


dll: dirname = dll
dll: envpath.c envpath.h
	(if not exist $(dirname) mkdir $(dirname)) && \
	cl $(clflags) $(commonflags) -LD -DDLL_BUILD envpath.c && \
	touch $(dirname)


psmod_build: Main.cs
	dotnet build $(dotnetflags) | findstr /v "Time Elapsed"

psmod: dirname = psmod
psmod: psmod_build BinEnvPath.psd1 dll
	(if not exist $(dirname) mkdir $(dirname)) && \
	copy BinEnvPath.psd1 psmod && \
	copy psmod_build\envpath_msil.dll psmod && \
	copy dll\envpath.dll psmod && \
	touch $(dirname)

clean:
	del vc140.pdb & rd /s /q bin obj psmod psmod_build dll cli & cd .
