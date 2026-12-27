"""Who is on which project, and who leads it. Everything the hub allows hangs off these two answers."""


class Projects:
    def __init__(self, projects: dict) -> None:
        self.projects = projects  # id -> {'manager': name, 'members': [names]}; shared, changed by accounts.py

    def projects_of(self, who: str) -> list[str]:
        return [p for p, info in self.projects.items() if who == info['manager'] or who in info['members']]

    def is_manager(self, who: str, project: str) -> bool:
        return self.projects[project]['manager'] == who
