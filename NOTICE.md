# Notices and attribution

EDR-Simulator is distributed under the GNU General Public License,
version 3. It was originally distributed under the MIT License.
The project was relicensed on 2026-12-08 by its copyright holder.

Copyright (c) 2026 Fabien / CybersecurIT. Original project credit: St0rn.

This project includes modified and independently integrated ideas from
[RedEdr](https://github.com/dobin/RedEdr), copyright its contributors and
distributed under GPLv3. The integration keeps EDR-Simulator's standalone
MSVC/C++17 architecture: it does not bundle RedEdr's kernel driver, PPL
service, injected DLL, web UI, or third-party binary libraries.

The RedEdr architecture and event-source selection informed the process,
thread, image, network, file, registry and call-stack monitoring profiles.
See the repository history for the corresponding modifications.
