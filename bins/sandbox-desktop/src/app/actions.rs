use super::*;
use sandbox_console::actions::{Action as ConsoleAction, InputKind};

pub(super) struct ActionForm {
    action: ConsoleAction,
    target: Option<SandboxId>,
    inputs: Vec<Entity<InputState>>,
}

impl DesktopApp {
    pub(super) fn actions_menu(&self, cx: &Context<Self>) -> impl IntoElement {
        let view = cx.entity().downgrade();
        let has_selection = self.selected.is_some();
        let docker_endpoint = self
            .sandboxes
            .iter()
            .find(|s| Some(&s.id) == self.selected.as_ref())
            .and_then(|s| s.docker_endpoint.clone());
        DropdownButton::new("actions")
            .small()
            .disabled(self.connected != Some(true) || self.action_busy)
            .button(
                Button::new("doctor")
                    .label("Doctor")
                    .tooltip("Use the arrow for sandbox and container actions")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_action(ConsoleAction::Doctor, window, cx)
                    })),
            )
            .dropdown_menu(move |menu, _, _| {
                let menu = if let Some(uri) = docker_endpoint.clone() {
                    menu.item(PopupMenuItem::new("Copy Docker endpoint").on_click(
                        move |_, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(uri.clone()));
                        },
                    ))
                } else {
                    menu
                };
                ConsoleAction::ALL
                    .into_iter()
                    .filter(|action| {
                        (has_selection || !action.requires_selection())
                            && (*action != ConsoleAction::Docker || docker_endpoint.is_none())
                    })
                    .fold(menu, |menu, action| {
                        let view = view.clone();
                        menu.item(PopupMenuItem::new(action.label()).on_click(
                            move |_, window, cx| {
                                view.update(cx, |this, cx| this.open_action(action, window, cx))
                                    .ok();
                            },
                        ))
                    })
            })
    }

    fn open_action(&mut self, action: ConsoleAction, window: &mut Window, cx: &mut Context<Self>) {
        if self.action_busy {
            return;
        }
        let target = if action.requires_selection() {
            self.selected.clone()
        } else {
            None
        };
        let inputs = action
            .fields()
            .iter()
            .map(|field| cx.new(|cx| InputState::new(window, cx).default_value(field.1)))
            .collect();
        self.action_form = Some(ActionForm {
            action,
            target,
            inputs,
        });
        if action.fields().is_empty() {
            self.submit_action(cx);
        }
        cx.notify();
    }

    fn submit_action(&mut self, cx: &mut Context<Self>) {
        let Some(form) = self.action_form.take() else {
            return;
        };
        let values = form
            .inputs
            .iter()
            .map(|input| input.read(cx).value().to_string())
            .collect::<Vec<_>>();
        let target = form.target.clone();
        let action = form.action;
        let client = self.client.clone();
        let endpoint = client.endpoint().clone();
        self.action_busy = true;
        self.log.push(Tone::Info, action.label());
        self.call(
            cx,
            async move { action.execute(&client, target.as_ref(), &values).await },
            move |this, result, cx| {
                this.action_busy = false;
                if this.client.endpoint() != &endpoint {
                    return;
                }
                match result {
                    Ok((output, spawned)) => {
                        if let Some(id) = spawned {
                            this.select_sandbox(id, cx);
                        }
                        this.log.push(Tone::Stdout, &output);
                        if matches!(
                            action,
                            ConsoleAction::Up | ConsoleAction::Down | ConsoleAction::Run
                        ) && form.target == this.selected
                        {
                            this.refresh_containers(cx);
                        }
                        this.refresh(cx);
                    }
                    Err(error) => {
                        this.log
                            .push(Tone::Error, &format!("{}: {error}", action.label()));
                    }
                }
            },
        );
    }

    pub(super) fn render_action_form(
        &self,
        form: &ActionForm,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let rows = form
            .action
            .fields()
            .iter()
            .zip(&form.inputs)
            .enumerate()
            .map(|(ix, (field, input))| {
                let kind = field.2;
                let input = input.clone();
                v_flex()
                    .gap_1()
                    .child(div().text_sm().child(field.0))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().flex_1().child(Input::new(&input)))
                            .when(kind != InputKind::Text, |row| {
                                row.child(Button::new(("pick", ix)).label("Browse…").on_click(
                                    cx.listener(move |this, _, window, cx| {
                                        this.pick_path(
                                            input.clone(),
                                            field.0,
                                            kind != InputKind::Directory,
                                            kind != InputKind::File,
                                            window,
                                            cx,
                                        );
                                    }),
                                ))
                            }),
                    )
            });
        let down = form.action == ConsoleAction::Down;
        v_flex()
            .id("action-form")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p_4()
            .gap_3()
            .max_w(px(850.))
            .child(div().text_lg().child(form.action.label()))
            .when_some(form.target.as_ref(), |el, id| {
                el.child(format!("Sandbox {id}"))
            })
            .children(rows)
            .when(down, |el| {
                el.child("This removes the project's containers and networks. Volumes are kept.")
            })
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("submit-action")
                            .label(if down {
                                "Confirm removal"
                            } else {
                                form.action.label()
                            })
                            .when(down, |button| button.danger())
                            .when(!down, |button| button.primary())
                            .on_click(cx.listener(|this, _, _, cx| this.submit_action(cx))),
                    )
                    .child(
                        Button::new("cancel-action")
                            .label("Cancel")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.action_form = None;
                                cx.notify();
                            })),
                    ),
            )
    }
}
