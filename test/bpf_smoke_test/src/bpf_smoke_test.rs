// Copyright (C) 2026 The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#[test]
fn test_bpf_sysfs_paths_exist() {
    #[cfg(RELEASE_UPROBESTATS_LIBBPF)]
    {
        use std::path::Path;
        let paths = uprobestats_core::bpf_types::all_bpf_sysfs_paths();
        let mut missing_paths = Vec::new();
        for path in &paths {
            if !Path::new(path).exists() {
                missing_paths.push(*path);
            }
        }
        assert!(
            missing_paths.is_empty(),
            "The following BPF sysfs paths are missing: {:?}",
            missing_paths
        );
    }
}
