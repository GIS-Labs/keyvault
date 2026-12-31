//! End-to-end check against the real Windows OpenSSH agent: "新建 SSH 密钥" puts the key into
//! the agent (`ssh-add -l` lists it), the agent signs with it (what an SSH login needs), and
//! locking removes it; unlocking again adds it back.
//!
//! It changes the user's agent (a throwaway key is added and removed again), so it only runs
//! with `KEYVAULT_AGENT_TEST=1` and a running agent service. It never starts or changes the
//! service. All data is throwaway, in a temp directory.

use std::path::{Path, PathBuf};
use std::process::Command;

use keyvault_app::session::{SaveOutcome, Session};

const PW: &str = "agent-测试";

fn openssh(tool: &str) -> PathBuf {
    let sys = PathBuf::from(r"C:\Windows\System32\OpenSSH").join(format!("{tool}.exe"));
    if sys.exists() {
        sys
    } else {
        PathBuf::from(tool)
    }
}

fn agent_list() -> String {
    let out = Command::new(openssh("ssh-add"))
        .arg("-l")
        .output()
        .expect("run ssh-add");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn run_ok(cmd: &mut Command) -> String {
    let out = cmd.output().expect("spawn");
    assert!(
        out.status.success(),
        "{cmd:?} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Sign with the agent (ssh-keygen uses the agent when given only the public key) and verify.
fn agent_signs(dir: &Path, public: &str) {
    let pubfile = dir.join("key.pub");
    std::fs::write(&pubfile, format!("{public}\n")).unwrap();
    let data = dir.join("challenge.txt");
    std::fs::write(&data, "keyvault agent test").unwrap();
    run_ok(
        Command::new(openssh("ssh-keygen"))
            .args(["-Y", "sign", "-n", "file", "-f"])
            .arg(&pubfile)
            .arg(&data),
    );
    let signers = dir.join("allowed_signers");
    std::fs::write(&signers, format!("test@keyvault {public}\n")).unwrap();
    let sig = dir.join("challenge.txt.sig");
    let out = run_ok(
        Command::new(openssh("ssh-keygen"))
            .args(["-Y", "verify", "-n", "file", "-I", "test@keyvault", "-f"])
            .arg(&signers)
            .arg("-s")
            .arg(&sig)
            .stdin(std::fs::File::open(&data).unwrap()),
    );
    assert!(out.contains("Good"), "{out}");
}

#[test]
fn new_key_is_in_the_agent_signs_and_leaves_on_lock() {
    if std::env::var_os("KEYVAULT_AGENT_TEST").is_none() {
        eprintln!("KEYVAULT_AGENT_TEST not set: skipping the real SSH agent check");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("agent.kdbx");
    let comment = format!("keyvault-agent-test-{}", std::process::id());
    let mut s = Session::create(&db, PW, None).unwrap();
    let r = s.create_ssh_key("代理测试", &comment, true).unwrap();
    assert_eq!(r.save, SaveOutcome::Saved);
    assert_eq!(r.agent, Some(Ok(())), "agent service not running?");
    let fp = r.fingerprint.clone();
    let listed = agent_list();
    assert!(
        listed.contains(&fp) && listed.contains(&comment),
        "{listed}"
    );
    eprintln!(
        "ssh-add -l: {}",
        listed.lines().find(|l| l.contains(&fp)).unwrap()
    );
    agent_signs(dir.path(), &r.public_openssh);

    // Lock = drop the session.
    drop(s);
    assert!(
        !agent_list().contains(&fp),
        "key still in the agent after lock"
    );

    // Unlock again: "解锁时加入" puts it back; locking removes it again.
    let mut s = Session::unlock(&db, PW, None).unwrap();
    let report = s.load_agent_keys();
    assert_eq!(report.done, vec!["代理测试".to_string()], "{report:?}");
    assert!(agent_list().contains(&fp));
    let report = s.unload_agent_keys();
    assert_eq!(report.done.len(), 1);
    assert!(!agent_list().contains(&fp));
}
