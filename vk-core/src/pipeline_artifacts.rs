//! Pipeline artifacts: a placed CI job sharing files with the other jobs of its pipeline
//! through its guest's registry proxy, with `vk-agent cp`, `ls`, `rm` and `artifact`. The node
//! marks such a job VM with [`CMDLINE_KEY`] on the guest kernel command line, so the guest agent
//! puts itself on the job's `PATH`.

/// The guest kernel cmdline setting, `=1` when the job VM has a pipeline space to reach.
pub const CMDLINE_KEY: &str = "VIRTKIT_ARTIFACTS";
