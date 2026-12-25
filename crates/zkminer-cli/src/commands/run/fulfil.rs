//! The inline fulfil (`process_job_lifecycle`, from the moment a proof returns): what the miner
//! checks itself before it publishes a proof, and what its fulfil loop is held to.

#[cfg(test)]
mod tests {
    /// The inline lifecycle's fulfil loop, as written in `run.rs`.
    fn fulfil_loop() -> &'static str {
        let src = include_str!("../run.rs");
        let job = src
            .split_once("\nasync fn process_job_lifecycle(")
            .expect("process_job_lifecycle moved; move this with it")
            .1;
        let from = job
            .find("// 11. Fulfil on-chain.")
            .expect("the fulfil step");
        let to = job[from..]
            .find("// 12. Success")
            .expect("the step after the fulfil");
        &job[from..from + to]
    }

    /// A fulfil that was MINED and reverted leaves nothing pending: the loop must wait its ordinary
    /// retry interval, never the one second it gives a pooled transaction it is about to
    /// re-publish (each round after a mined revert would be a new transaction).
    #[test]
    fn a_mined_revert_waits_the_ordinary_interval() {
        let f = fulfil_loop();
        assert!(
            f.contains(".is_some_and(FulfilFailure::pending_unconfirmed);"),
            "the loop no longer asks the failure whether a send is pending"
        );
        assert!(
            !f.contains("f.published && f.class"),
            "published + Unknown is also what a mined revert with no readable reason looks like"
        );
        // The one-second arm is that flag's alone, and it comes after the release-point check.
        let release_point = f
            .find(
                "Some(b) if b <= FULFIL_RETRY_WAIT + Duration::from_secs(MIN_ATTEMPT_BUDGET_SECS)",
            )
            .expect("the release-point check");
        let at_once = f
            .find("_ if published_unconfirmed => tokio::time::sleep(Duration::from_secs(1)).await,")
            .expect("the resume-at-once arm");
        let ordinary = f
            .find("_ => tokio::time::sleep(FULFIL_RETRY_WAIT).await,")
            .expect("the ordinary wait");
        assert!(release_point < at_once && at_once < ordinary);
        assert_eq!(f.matches("Duration::from_secs(1)").count(), 1);
    }

    /// The chain client's hold after mined reverts is logged as what it is (no protocol state
    /// credits its time), and still ends at the release point like every kept fulfil.
    #[test]
    fn the_mined_revert_hold_is_named() {
        let f = fulfil_loop();
        let hold = f
            .find("FulfilClass::Keep if name == zkminer_chain::jobs::MINED_REVERT_HOLD_NAME =>")
            .expect("the hold's own arm");
        let keep = f
            .find("FulfilClass::Keep => tracing::warn!(")
            .expect("the Keep arm");
        assert!(
            hold < keep,
            "the named arm must come first, or Keep takes it"
        );
    }
}
