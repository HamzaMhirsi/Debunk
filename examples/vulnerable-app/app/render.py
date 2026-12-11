from jinja2 import Environment, Template


def render_user_template(source, **ctx):
    env = Environment()
    return env.from_string(source).render(**ctx)
